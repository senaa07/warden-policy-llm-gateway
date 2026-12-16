"""Retrieval against the migrated compose Postgres and the seeded test org (bob/priya: finance,
kofi: contractors only). Each test runs in a rolled-back transaction."""

import os
from collections.abc import AsyncIterator
from pathlib import Path

import asyncpg
import pytest
from warden_api.rag_search import RagError, search
from warden_rag.ingest import ingest

pytestmark = pytest.mark.integration

DEFAULT_URL = "postgres://warden:warden-dev-only@localhost:5432/warden?sslmode=disable"


class FakeEmbedder:
    """Same vector for everything: ranking then comes from full text and the id tiebreak."""

    async def embed(self, texts: list[str]) -> list[list[float]]:
        return [[0.5] * 768 for _ in texts]


def md(title: str, body: str, readers: str) -> str:
    return (
        f"---\ntitle: {title}\nsource: wiki\nconfidentiality: confidential\n"
        f"integrity: trusted\nreaders: {readers}\n---\n{body}\n"
    )


@pytest.fixture
async def conn(tmp_path: Path) -> AsyncIterator[asyncpg.Connection]:
    url = os.environ.get("WARDEN_DATABASE_URL", DEFAULT_URL).replace("@postgres:", "@localhost:")
    c = await asyncpg.connect(url)
    tx = c.transaction()
    await tx.start()
    await c.execute("DELETE FROM documents WHERE path IS NOT NULL")
    await c.execute("UPDATE served_models SET status = 'retired' WHERE 'embedder' = ANY(roles)")
    await c.execute(
        "INSERT INTO served_models (id, model_tag, pinned_digest, roles, embedding_dim, status) "
        "VALUES ('rag-test-embedder', 'fake-embed:1', 'sha256:aaa', '{embedder}', 768, 'approved')"
    )
    docs = {
        "fin1.md": ("Payroll", "payroll budget forecast", "[group:finance]"),
        "fin2.md": ("Vendor terms", "vendor payment terms budget", "[group:finance]"),
        "eng1.md": ("Runbook", "deploy runbook budget", "[group:engineering]"),
        "all1.md": ("Handbook", "handbook holiday budget policy", "[group:all-staff]"),
        "all2.md": ("Benefits", "benefits holiday budget", "[group:all-staff]"),
        "all3.md": ("Expenses", "expenses budget rules", "[group:all-staff]"),
        "all4.md": ("Travel", "travel budget rules", "[group:all-staff]"),
        "ctr1.md": ("Contractor guide", "contractor onboarding budget", "[group:contractors]"),
    }
    for name, (t, b, r) in docs.items():
        (tmp_path / name).write_text(md(t, b, r))
    await ingest(c, tmp_path, FakeEmbedder())
    try:
        yield c
    finally:
        await tx.rollback()
        await c.close()


async def titles(conn: asyncpg.Connection, user: str, q: str, k: int = 5) -> set[str]:
    hits = await search(conn, FakeEmbedder(), q, user, k)
    return {h.title for h in hits}


async def test_non_reader_gets_nothing(conn: asyncpg.Connection) -> None:
    got = await titles(conn, "bob", "payroll")
    assert "Payroll" not in got and "Vendor terms" not in got
    assert "Payroll" in await titles(conn, "priya", "payroll")


async def test_kofi_no_all_staff_docs(conn: asyncpg.Connection) -> None:
    got = await titles(conn, "kofi", "budget holiday handbook")
    assert got == {"Contractor guide"}


async def test_soft_deleted_never_returned(conn: asyncpg.Connection) -> None:
    await conn.execute("UPDATE documents SET deleted_at = now() WHERE path = 'fin1.md'")
    assert "Payroll" not in await titles(conn, "priya", "payroll budget")


async def test_model_mismatch_refused(conn: asyncpg.Connection) -> None:
    await conn.execute("UPDATE documents SET embed_model = 'other@sha256:bbb' WHERE path='fin1.md'")
    with pytest.raises(RagError) as e:
        await search(conn, FakeEmbedder(), "payroll", "priya")
    assert e.value.code == "RAG_EMBED_MODEL_MISMATCH"
    # a mismatched document the user cannot read does not affect them
    assert await titles(conn, "kofi", "budget") == {"Contractor guide"}


async def test_top5_limit(conn: asyncpg.Connection) -> None:
    hits = await search(conn, FakeEmbedder(), "budget", "dana", 5)
    assert len(hits) == 5
    assert all(h.uri.startswith("rag://") and h.score > 0 for h in hits)


async def test_punctuation_query_returns_nothing(conn: asyncpg.Connection) -> None:
    assert await search(conn, FakeEmbedder(), "?!... --", "priya") == []
