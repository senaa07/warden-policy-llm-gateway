"""Ingest against the migrated compose Postgres. Every test runs inside a transaction that is
rolled back, so the real corpus rows are never touched."""

import os
from collections.abc import AsyncIterator
from pathlib import Path

import asyncpg
import pytest
from warden_rag.ingest import ingest

pytestmark = pytest.mark.integration

DEFAULT_URL = "postgres://warden:warden-dev-only@localhost:5432/warden?sslmode=disable"


class FakeEmbedder:
    model = "fake-embed:1"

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
    url = os.environ.get("WARDEN_DATABASE_URL", DEFAULT_URL).replace("@postgres:", "@localhost:")
    c = await asyncpg.connect(url)
    tx = c.transaction()
    await tx.start()
    await c.execute("DELETE FROM documents WHERE path IS NOT NULL")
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


async def test_reingest_unchanged_noop(conn: asyncpg.Connection, tmp_path: Path) -> None:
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


async def test_edit_replaces_chunks(conn: asyncpg.Connection, tmp_path: Path) -> None:
    (tmp_path / "a.md").write_text(md("A", "old " * 1000))
    await ingest(conn, tmp_path, FakeEmbedder())
    assert await n_chunks(conn, "a.md") == 2
    (tmp_path / "a.md").write_text(md("A", "brand new text"))
    rep = await ingest(conn, tmp_path, FakeEmbedder())
    assert rep.updated == ["a.md"]
    texts = await conn.fetch(
        "SELECT content FROM chunks c JOIN documents d ON d.id = c.document_id WHERE d.path='a.md'"
    )
    assert [r["content"] for r in texts] == ["brand new text"]


async def test_removed_file_soft_deleted(conn: asyncpg.Connection, tmp_path: Path) -> None:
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


async def test_embed_model_stored(conn: asyncpg.Connection, tmp_path: Path) -> None:
    (tmp_path / "a.md").write_text(md("A", "alpha"))
    await ingest(conn, tmp_path, FakeEmbedder())
    row = await conn.fetchrow(
        "SELECT embed_model, readers, confidentiality, uri FROM documents WHERE path='a.md'"
    )
    assert row is not None and row["embed_model"] == "fake-embed:1"
    assert row["readers"] == ["group:finance"] and row["uri"] == "rag://a.md"


async def test_rejected_existing_file_soft_deleted(
    conn: asyncpg.Connection, tmp_path: Path
) -> None:
    (tmp_path / "a.md").write_text(md("A", "alpha", readers="[group:all-staff]"))
    (tmp_path / "b.md").write_text(md("B", "beta"))
    (tmp_path / "c.md").write_text(md("C", "gamma"))
    await ingest(conn, tmp_path, FakeEmbedder())
    assert await n_chunks(conn, "a.md") == 1
    (tmp_path / "a.md").write_text(md("A", "alpha", readers="[group:all-staff, priay]"))  # typo
    (tmp_path / "b.md").write_text(md("B", "   "))  # valid labels, empty body
    rep = await ingest(conn, tmp_path, FakeEmbedder())
    assert {e.path for e in rep.rejected} == {"a.md", "b.md"}
    assert sorted(rep.deleted) == ["a.md", "b.md"] and rep.unchanged == ["c.md"]
    for path in ("a.md", "b.md"):
        assert await n_chunks(conn, path) == 0
        assert await conn.fetchval(
            "SELECT deleted_at IS NOT NULL FROM documents WHERE path=$1", path
        )
    assert await n_chunks(conn, "c.md") == 1
    (tmp_path / "a.md").write_text(md("A", "alpha", readers="[group:all-staff]"))  # fixed: back
    again = await ingest(conn, tmp_path, FakeEmbedder())
    assert again.updated == ["a.md"] and await n_chunks(conn, "a.md") == 1
