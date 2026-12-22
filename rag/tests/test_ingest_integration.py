"""Ingest against the migrated compose Postgres. Every test runs inside a transaction that is
rolled back, so the real corpus rows are never touched."""

import os
from collections.abc import AsyncIterator, Awaitable
from pathlib import Path

import asyncpg
import pytest
from warden_common.errors import WardenError
from warden_rag.ingest import ingest

pytestmark = pytest.mark.integration

DEFAULT_URL = "postgres://warden:warden-dev-only@localhost:5432/warden_test?sslmode=disable"


class FakeEmbedder:
    def __init__(self) -> None:
        self.calls = 0

    async def embed(self, texts: list[str]) -> list[list[float]]:
        self.calls += 1
        return [[0.5] * 768 for _ in texts]


def md(title: str, body: str, readers: str = "[group:finance]") -> str:
    return (
        f"---\ntitle: {title}\nsource: wiki\nconfidentiality: confidential\n"
        f"integrity: trusted\nreaders: {readers}\n---\n{body}\n"
    )


@pytest.fixture
async def conn() -> AsyncIterator[asyncpg.Connection]:
    url = os.environ.get("WARDEN_TEST_DATABASE_URL", DEFAULT_URL).replace(
        "@postgres:", "@localhost:"
    )
    c = await asyncpg.connect(url)
    tx = c.transaction()
    await tx.start()
    await c.execute("DELETE FROM documents WHERE path IS NOT NULL")
    # exactly one approved embedder, whatever the dev registry holds (rolled back with the rest)
    await c.execute("UPDATE served_models SET status = 'retired' WHERE 'embedder' = ANY(roles)")
    await c.execute(
        "INSERT INTO served_models (id, model_tag, pinned_digest, roles, embedding_dim, status) "
        "VALUES ('rag-test-embedder', 'fake-embed:1', 'sha256:aaa', '{embedder}', 768, 'approved')"
    )
    try:
        yield c
    finally:
        await tx.rollback()
        await c.close()


async def n_chunks(conn: asyncpg.Connection, path: str) -> int:
    return int(
        await conn.fetchval(
            "SELECT count(*) FROM chunks c JOIN documents d ON d.id = c.document_id "
            "WHERE d.path = $1",
            path,
        )
    )


async def test_reingest_lifecycle(conn: asyncpg.Connection, tmp_path: Path) -> None:
    # was test_reingest_unchanged_noop
    (tmp_path / "a.md").write_text(md("A", "alpha beta gamma"))
    emb = FakeEmbedder()
    first = await ingest(conn, tmp_path, emb)
    assert first.added == ["a.md"]
    calls = emb.calls
    second = await ingest(conn, tmp_path, emb)
    assert second.unchanged == ["a.md"] and not second.added and not second.updated
    assert emb.calls == calls  # nothing re-embedded
    assert await conn.fetchval("SELECT count(*) FROM documents WHERE path = 'a.md'") == 1
    assert await n_chunks(conn, "a.md") == 1

    # was test_edit_replaces_chunks
    (tmp_path / "a.md").write_text(md("A", "old " * 900))
    await ingest(conn, tmp_path, FakeEmbedder())
    assert await n_chunks(conn, "a.md") == 2
    (tmp_path / "a.md").write_text(md("A", "brand new text"))
    rep = await ingest(conn, tmp_path, FakeEmbedder())
    assert rep.updated == ["a.md"]
    texts = await conn.fetch(
        "SELECT content FROM chunks c JOIN documents d ON d.id = c.document_id WHERE d.path='a.md'"
    )
    assert [r["content"] for r in texts] == ["brand new text"]

    # a new chunk size cuts and embeds the unchanged file again, once
    (tmp_path / "a.md").write_text(md("A", "word " * 300))
    await ingest(conn, tmp_path, FakeEmbedder())
    assert await n_chunks(conn, "a.md") == 1
    assert (await ingest(conn, tmp_path, FakeEmbedder(), 100)).updated == ["a.md"]
    assert await n_chunks(conn, "a.md") == 4
    assert (await ingest(conn, tmp_path, FakeEmbedder(), 100)).unchanged == ["a.md"]

    # was test_removed_file_soft_deleted
    (tmp_path / "a.md").write_text(md("A", "alpha"))
    (tmp_path / "b.md").write_text(md("B", "beta"))
    await ingest(conn, tmp_path, FakeEmbedder())
    (tmp_path / "b.md").unlink()
    rep = await ingest(conn, tmp_path, FakeEmbedder())
    assert rep.deleted == ["b.md"] and rep.unchanged == ["a.md"]
    assert await conn.fetchval("SELECT deleted_at IS NOT NULL FROM documents WHERE path='b.md'")
    assert await n_chunks(conn, "b.md") == 0
    assert await n_chunks(conn, "a.md") == 1
    again = await ingest(conn, tmp_path, FakeEmbedder())  # already deleted: not reported again
    assert again.deleted == []

    # was test_rejected_existing_file_soft_deleted
    tmp_path = tmp_path / "rejected"  # fresh corpus dir
    tmp_path.mkdir()
    for name in ("labels", "reader", "body"):
        (tmp_path / f"{name}.md").write_text(md(name, "alpha", readers="[group:all-staff]"))
    (tmp_path / "ok.md").write_text(md("ok", "gamma"))
    await ingest(conn, tmp_path, FakeEmbedder())
    for name in ("labels", "reader", "body"):
        assert await n_chunks(conn, f"{name}.md") == 1
    (tmp_path / "labels.md").write_text("---\ntitle: labels\n---\nalpha\n")  # labels now missing
    (tmp_path / "reader.md").write_text(
        md("reader", "alpha", readers="[group:all-staff, priya]")
    )  # a person: refused
    (tmp_path / "body.md").write_text(md("body", "   "))  # valid labels, empty body
    rep = await ingest(conn, tmp_path, FakeEmbedder())
    gone = ["body.md", "labels.md", "reader.md"]
    assert sorted(e.path for e in rep.rejected) == gone
    assert sorted(rep.deleted) == gone and rep.unchanged == ["ok.md"]
    for path in gone:
        assert await n_chunks(conn, path) == 0
        assert await conn.fetchval(
            "SELECT deleted_at IS NOT NULL FROM documents WHERE path=$1", path
        )
    assert await n_chunks(conn, "ok.md") == 1
    (tmp_path / "reader.md").write_text(md("reader", "alpha", readers="[group:all-staff]"))
    again = await ingest(conn, tmp_path, FakeEmbedder())  # fixed: comes back
    assert again.updated == ["reader.md"] and await n_chunks(conn, "reader.md") == 1


async def test_rejected_file_does_not_block_others(
    conn: asyncpg.Connection, tmp_path: Path
) -> None:
    (tmp_path / "good.md").write_text(md("Good", "fine"))
    (tmp_path / "nolabels.md").write_text("no front matter at all")
    (tmp_path / "ghost.md").write_text(md("Ghost", "x", readers="[ghost]"))
    rep = await ingest(conn, tmp_path, FakeEmbedder())
    assert rep.added == ["good.md"]
    assert {e.path for e in rep.rejected} == {"nolabels.md", "ghost.md"}
    assert await conn.fetchval("SELECT count(*) FROM documents WHERE path='ghost.md'") == 0


async def test_embedder_rules(conn: asyncpg.Connection, tmp_path: Path) -> None:
    # was test_embed_model_stored
    (tmp_path / "a.md").write_text(md("A", "alpha"))
    await ingest(conn, tmp_path, FakeEmbedder())
    row = await conn.fetchrow(
        "SELECT embed_model, readers, confidentiality, uri FROM documents WHERE path='a.md'"
    )
    assert row is not None and row["embed_model"] == "fake-embed:1@sha256:aaa"  # tag@digest
    assert row["readers"] == ["group:finance"] and row["uri"] == "rag://a.md"

    # was test_two_approved_embedders_refused
    await conn.execute(
        "INSERT INTO served_models (id, model_tag, pinned_digest, roles, embedding_dim, status) "
        "VALUES ('rag-test-embedder-2', 'other:1', 'sha256:bbb', '{embedder}', 768, 'approved')"
    )
    with pytest.raises(WardenError) as e:
        await ingest(conn, tmp_path, FakeEmbedder())
    assert e.value.code == "EMBED_MODEL_UNAVAILABLE"


@pytest.mark.parametrize("status", ["quarantined", "candidate", "retired"])
async def test_no_approved_embedder_refused(
    conn: asyncpg.Connection, tmp_path: Path, status: str
) -> None:
    await conn.execute(
        "UPDATE served_models SET status = $1::model_status WHERE id = 'rag-test-embedder'", status
    )
    (tmp_path / "a.md").write_text(md("A", "alpha"))
    with pytest.raises(WardenError) as e:
        await ingest(conn, tmp_path, FakeEmbedder())
    assert e.value.code == "EMBED_MODEL_UNAVAILABLE"
    assert await conn.fetchval("SELECT count(*) FROM documents WHERE path = 'a.md'") == 0


async def test_registry_change_reembeds_unchanged_files(
    conn: asyncpg.Connection, tmp_path: Path
) -> None:
    (tmp_path / "a.md").write_text(md("A", "alpha"))
    emb = FakeEmbedder()
    await ingest(conn, tmp_path, emb)
    await conn.execute(
        "UPDATE served_models SET pinned_digest = 'sha256:new' WHERE id = 'rag-test-embedder'"
    )
    calls = emb.calls
    rep = await ingest(conn, tmp_path, emb)  # same sha256, different embedder identity
    assert rep.updated == ["a.md"] and rep.unchanged == [] and emb.calls > calls
    stored = await conn.fetchval("SELECT embed_model FROM documents WHERE path = 'a.md'")
    assert stored == "fake-embed:1@sha256:new"
    assert await n_chunks(conn, "a.md") == 1


async def test_rule_group_readers_and_no_person(conn: asyncpg.Connection, tmp_path: Path) -> None:
    corpus = Path(__file__).resolve().parents[1] / "corpus"
    real = {
        p: (corpus / p).read_text()
        for p in ("finance/payroll-totals-2026.md", "hr/review-calibration-2026.md")
    }
    for rel, text in real.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    rep = await ingest(conn, tmp_path, FakeEmbedder())
    assert sorted(rep.added) == sorted(real) and not rep.rejected
    readers = {
        r["path"]: r["readers"]
        for r in await conn.fetch("SELECT path, readers FROM documents WHERE path IS NOT NULL")
    }
    assert readers["finance/payroll-totals-2026.md"] == ["group:finance-leadership", "group:ceo"]

    def readable_by() -> Awaitable[list[asyncpg.Record]]:
        return conn.fetch(
            "SELECT d.path, m.member_id FROM documents d JOIN group_members m ON m.group_id = ANY(d.readers)"
            " WHERE d.path IS NOT NULL ORDER BY 1, 2"
        )

    before = await readable_by()
    again = await ingest(
        conn, tmp_path, FakeEmbedder()
    )  # re-ingest: nothing changes, access included
    assert again.unchanged and not again.updated and not again.rejected
    (tmp_path / "finance/payroll-totals-2026.md").write_text(
        real["finance/payroll-totals-2026.md"] + "\nNote.\n"
    )
    assert (await ingest(conn, tmp_path, FakeEmbedder())).updated == [
        "finance/payroll-totals-2026.md"
    ]
    assert await readable_by() == before  # re-embedding the changed file keeps who can read it
    # a person is refused with a clear message, and what was stored for the file is withdrawn
    (tmp_path / "finance/payroll-totals-2026.md").write_text(
        md("P", "alpha", readers="[dana, maya]")
    )
    rep = await ingest(conn, tmp_path, FakeEmbedder())
    assert next(e.reason for e in rep.rejected).startswith("reader(s) dana, maya name a person")
    assert await n_chunks(conn, "finance/payroll-totals-2026.md") == 0
    with pytest.raises(asyncpg.CheckViolationError):  # and the database refuses it as well
        await conn.execute(
            "UPDATE documents SET readers = '{dana}' WHERE path = 'hr/review-calibration-2026.md'"
        )
