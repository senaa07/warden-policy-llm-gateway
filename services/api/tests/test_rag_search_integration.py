"""Retrieval against the migrated compose Postgres and the seeded test org (bob/priya: finance,
kofi: contractors only). Each test runs in a rolled-back transaction."""

import os
from collections.abc import AsyncIterator
from pathlib import Path

import asyncpg
import pytest
from warden_api import rag_search
from warden_api.rag_search import RagError, principals_of, search
from warden_rag.ingest import ingest

pytestmark = pytest.mark.integration

DEFAULT_URL = "postgres://warden:warden-dev-only@localhost:5432/warden_test?sslmode=disable"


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
    url = os.environ.get("WARDEN_TEST_DATABASE_URL", DEFAULT_URL).replace(
        "@postgres:", "@localhost:"
    )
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
        "pub1.md": ("Public FAQ", "public faq budget answers", "[public]"),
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


async def _non_reader(conn: asyncpg.Connection) -> None:
    got = await titles(conn, "bob", "payroll")
    assert "Payroll" not in got and "Vendor terms" not in got
    assert "Payroll" in await titles(conn, "priya", "payroll")


async def _kofi_no_all_staff(conn: asyncpg.Connection) -> None:
    got = await titles(conn, "kofi", "budget holiday handbook")
    assert got == {"Contractor guide", "Public FAQ"}


async def _public_readable(conn: asyncpg.Connection) -> None:
    for user in ("kofi", "bob", "priya"):
        assert "public" in await principals_of(conn, user)
        assert "Public FAQ" in await titles(conn, user, "public faq")
    await conn.execute("UPDATE principals SET disabled_at = now() WHERE id = 'kofi'")
    assert await search(conn, FakeEmbedder(), "public faq", "kofi") == []


async def _missing_or_disabled_user(conn: asyncpg.Connection) -> None:
    assert await search(conn, FakeEmbedder(), "budget", "nobody") == []
    await conn.execute("UPDATE principals SET disabled_at = now() WHERE id = 'priya'")
    assert await principals_of(conn, "priya") == []
    assert await search(conn, FakeEmbedder(), "budget", "priya") == []


async def _disabled_group(conn: asyncpg.Connection) -> None:
    assert "group:finance" in await principals_of(conn, "priya")
    assert "Payroll" in await titles(conn, "priya", "payroll")
    await conn.execute("UPDATE principals SET disabled_at = now() WHERE id = 'group:finance'")
    assert "group:finance" not in await principals_of(conn, "priya")
    assert "Payroll" not in await titles(conn, "priya", "payroll")


@pytest.mark.parametrize(
    "case",
    [_non_reader, _kofi_no_all_staff, _public_readable, _missing_or_disabled_user, _disabled_group],
    ids=lambda f: f.__name__.lstrip("_"),
)
async def test_readers_enforced(conn: asyncpg.Connection, case) -> None:  # type: ignore[no-untyped-def]
    await case(conn)


async def test_soft_deleted_and_model_mismatch(conn: asyncpg.Connection) -> None:
    # test_soft_deleted_never_returned
    await conn.execute("UPDATE documents SET deleted_at = now() WHERE path = 'fin1.md'")
    assert "Payroll" not in await titles(conn, "priya", "payroll budget")

    # test_model_mismatch_refused
    await conn.execute("UPDATE documents SET deleted_at = NULL WHERE path = 'fin1.md'")
    await conn.execute("UPDATE documents SET embed_model = 'other@sha256:bbb' WHERE path='fin1.md'")
    with pytest.raises(RagError) as e:
        await search(conn, FakeEmbedder(), "payroll", "priya")
    assert e.value.code == "RAG_EMBED_MODEL_MISMATCH"
    # a mismatched document the user cannot read does not affect them
    assert await titles(conn, "kofi", "budget") == {"Contractor guide", "Public FAQ"}


async def test_ranking_and_limits(
    conn: asyncpg.Connection, monkeypatch: pytest.MonkeyPatch
) -> None:
    # test_top_k_limit (default 3)
    assert len(await search(conn, FakeEmbedder(), "budget", "dana")) == 3
    hits = await search(conn, FakeEmbedder(), "budget", "dana", 5)
    assert len(hits) == 5
    assert all(h.uri.startswith("rag://") and h.score > 0 for h in hits)

    # test_max_distance_env
    monkeypatch.setenv("RAG_MAX_DISTANCE", "1.5")
    assert await search(conn, QueryEmbedder(), "zzqx florp", "dana") != []
    monkeypatch.setenv("RAG_MAX_DISTANCE", "abc")
    with pytest.raises(RagError):
        await search(conn, QueryEmbedder(), "zzqx", "dana")
    monkeypatch.delenv("RAG_MAX_DISTANCE")

    # test_query_cap_and_k_clamp
    with pytest.raises(RagError) as e:
        await search(conn, FakeEmbedder(), "a" * 1001, "priya")
    assert e.value.code == "RAG_QUERY_TOO_LONG"
    assert len(await search(conn, FakeEmbedder(), "budget", "dana", -3)) == 1
    assert len(await search(conn, FakeEmbedder(), "budget", "dana", 500)) <= 20


async def test_irrelevant_queries_return_nothing(conn: asyncpg.Connection) -> None:
    # test_punctuation_query_returns_nothing
    assert await search(conn, FakeEmbedder(), "?!... --", "priya") == []

    # test_unrelated_query_returns_nothing
    assert await search(conn, QueryEmbedder(), "zzqx florp", "dana") == []


class QueryEmbedder:
    """Documents are embedded as all-ones (see FakeEmbedder). `close` = same direction (distance 0),
    anything else = orthogonal (distance 1)."""

    async def embed(self, texts: list[str]) -> list[list[float]]:
        def vec(t: str) -> list[float]:
            if t.startswith("close"):
                return [0.5] * 768
            return [0.5] * 384 + [-0.5] * 384

        return [vec(t) for t in texts]


async def titles_far(conn: asyncpg.Connection, user: str, q: str) -> set[str]:
    return {h.title for h in await search(conn, QueryEmbedder(), q, user, 5)}


class MidEmbedder:
    """Distance ~0.55 from every document: past the 0.50 vector bound, inside the 0.60 text bound."""

    async def embed(self, texts: list[str]) -> list[list[float]]:
        return [[1.0] * 156 + [0.0] * 612 for _ in texts]


async def test_close_and_keyword_hits(conn: asyncpg.Connection) -> None:
    # test_close_query_returns_hits
    assert await search(conn, QueryEmbedder(), "close zzqx", "dana") != []

    # an exact term is found however far its meaning is; only for a reader, and only when every word is there
    assert await titles_far(conn, "priya", "payroll") == {"Payroll"}
    assert await titles_far(conn, "bob", "payroll") == set()
    assert await titles_far(conn, "priya", "payroll zzqx") == set()
    # a word of many chunks, or a long query, is no exact term: the vector bound holds
    assert await titles_far(conn, "dana", "budget") == set()
    assert await titles_far(conn, "priya", "vendor payment terms") == {"Vendor terms"}
    assert await titles_far(conn, "priya", "vendor payment terms budget vendor") == set()
    hits = await search(conn, MidEmbedder(), "payroll", "priya")
    assert {h.title for h in hits} == {"Payroll"}

    # test_relative_cut_drops_hits_much_worse_than_the_best
    await conn.execute(  # distance ~0.19 to a `close` query; the all-ones chunks are at 0
        "UPDATE chunks SET embedding = $1::vector WHERE document_id = "
        "(SELECT id FROM documents WHERE path = 'ctr1.md')",
        "[" + ",".join(["1"] * 500 + ["0"] * 268) + "]",
    )
    assert await titles(conn, "kofi", "close budget") == {"Public FAQ"}

    # test_corpus_public_docs_retrievable
    await ingest(conn, Path(__file__).parents[3] / "rag" / "corpus", FakeEmbedder())
    n = await conn.fetchval(
        "SELECT count(*) FROM documents WHERE readers = '{public}' AND deleted_at IS NULL"
    )
    assert n >= 3
    assert "Pricing" in await titles(conn, "kofi", "pricing")


async def test_vector_index_is_usable_and_never_costs_results(
    conn: asyncpg.Connection, monkeypatch: pytest.MonkeyPatch
) -> None:
    args = (["group:finance"], "fake-embed:1@sha256:aaa", str([0.5] * 768), 100, "budget")
    for off in ("enable_seqscan", "enable_bitmapscan", "enable_sort"):
        await conn.execute(f"SET LOCAL {off} = off")
    plan = "\n".join(
        r[0] for r in await conn.fetch("EXPLAIN " + rag_search._VECTOR_SQL, *args)
    )  # a second sort key would make this impossible
    assert "chunks_embedding_idx" in plan and "Sort" not in plan
    exact = await conn.fetch("EXPLAIN " + rag_search._EXACT_SQL, *args)
    assert "chunks_embedding_idx" not in "\n".join(r[0] for r in exact)

    # the index gave up before it found this user's chunks: they are still found, and nobody else's
    monkeypatch.setattr(
        rag_search, "_VECTOR_SQL", rag_search._VECTOR_SQL.replace("WHERE", "WHERE false AND")
    )
    assert await titles(conn, "kofi", "close zzqx") == {"Contractor guide", "Public FAQ"}
