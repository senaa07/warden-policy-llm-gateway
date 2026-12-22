"""Hybrid retrieval over `chunks`: cosine top-20 + keyword top-20, RRF (k=60), top-k (default 3).

Keywords, two ways, neither of which reads every chunk that has a common word:
- a short query (at most RARE_WORDS words) whose words are all in at most RARE_MAX readable chunks is an
  exact term (an invoice number, a name): those chunks are hits whatever their distance;
- otherwise keywords only rank the NEAR nearest chunks of the vector search.

Three distance rules keep a shared common word ("policy") from pulling in an unrelated document: a vector
candidate must be within max_distance(); a keyword candidate that is not an exact term must be within
max_distance() + TEXT_EXTRA; and every hit must be within RELATIVE_MARGIN of the best candidate.

Vector ranking walks the HNSW index (iterative scan: it goes on until enough readable chunks are found).
The index stops after hnsw.max_scan_tuples rows, so when it returns too few, the ranking is done again
exactly over the user's readable chunks: narrow access never means fewer results.

The readers filter and the soft-delete filter are in the SQL of both rankings, so a row the user
cannot read is never fetched. Chunks whose document was embedded with another model than the
current approved embedder are excluded in SQL (never ranked lower); if any readable document is in
that state the search is refused (RAG_EMBED_MODEL_MISMATCH) instead of silently returning fewer
results. Hits carry no content: the firewall reads content and labels itself.
"""

import os
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol

from warden_common.embedder import current_embed_model
from warden_common.errors import WardenError

CANDIDATES = 20
RRF_K = 60
MAX_QUERY_CHARS = 1000
# Cosine distance (0 = identical) above which a chunk is not a vector candidate. Measured on the
# real corpus (nomic-embed-text): the right document is 0.19-0.36 for on-topic queries, an
# unrelated document that shares a word ("policy") is 0.44-0.55, unrelated queries' best hit is
# 0.54-0.60. RAG_MAX_DISTANCE overrides it.
DEFAULT_MAX_DISTANCE = 0.50
# A chunk found only by full text (not close enough as a vector) must still be within
# max_distance() + TEXT_EXTRA, so a keyword match cannot pull in an unrelated document.
TEXT_EXTRA = 0.10
# Relative cut: drop a hit whose distance is more than this above the best candidate's. With
# refund-policy at 0.26 this drops parental-leave (0.49) and expense-policy (0.44) but keeps the
# related refund runbook (0.38).
RELATIVE_MARGIN = 0.12
DEFAULT_K = 3
NEAR = 100  # nearest chunks the keywords rank
RARE_MAX, RARE_WORDS = 5, 4


class RagError(WardenError):
    def __init__(self, code: str, message: str | None = None, status: int = 409) -> None:
        super().__init__(code, message or code, status)


class EmbedderLike(Protocol):
    async def embed(self, texts: list[str]) -> list[list[float]]: ...


@dataclass(frozen=True)
class ChunkHit:
    chunk_id: str
    document_id: str
    title: str
    uri: str
    score: float


def _rrf_scores(rankings: list[list[str]], k: int = RRF_K) -> dict[str, float]:
    scores: dict[str, float] = {}
    for ranking in rankings:
        for rank, item in enumerate(ranking, start=1):
            scores[item] = scores.get(item, 0.0) + 1.0 / (k + rank)
    return scores


def rrf(rankings: list[list[str]], k: int = RRF_K) -> list[str]:
    scores = _rrf_scores(rankings, k)
    return sorted(scores, key=lambda i: -scores[i])  # stable: ties keep first-seen order


def max_distance() -> float:
    raw = os.environ.get("RAG_MAX_DISTANCE", "")
    if not raw:
        return DEFAULT_MAX_DISTANCE
    try:
        v = float(raw)
    except ValueError:
        v = -1.0
    if not 0.0 <= v <= 2.0:
        raise RagError("RAG_CONFIG_INVALID", "RAG_MAX_DISTANCE must be a number in [0, 2]", 500)
    return v


async def principals_of(conn: Any, user_id: str) -> list[str]:
    """The user id, `public` (readers containing public: anyone in the org) and its enabled groups
    (one level). A missing or disabled user has none."""
    if not await conn.fetchval(
        "SELECT EXISTS (SELECT 1 FROM principals WHERE id = $1 AND disabled_at IS NULL)", user_id
    ):
        return []
    rows = await conn.fetch(
        "SELECT m.group_id FROM group_members m JOIN principals g ON g.id = m.group_id "
        "WHERE m.member_id = $1 AND g.disabled_at IS NULL",
        user_id,
    )
    return [user_id, "public", *sorted(r["group_id"] for r in rows)]


# The order is the bare distance: with a second sort key Postgres cannot use the HNSW index. The distance
# limit and the tie-break are applied by the caller, a limit inside would make the index scan on for nothing.
_VECTOR_SQL = """
SELECT c.id, c.embedding <=> $3::vector AS dist, c.tsv @@ q AS matched, ts_rank(c.tsv, q) AS rank
FROM chunks c JOIN documents d ON d.id = c.document_id, plainto_tsquery('english', $5) q
WHERE c.readers && $1::text[] AND d.deleted_at IS NULL AND d.embed_model = $2
ORDER BY c.embedding <=> $3::vector LIMIT $4
"""
# `+ 0` keeps the index out: every readable chunk is compared.
_EXACT_SQL = _VECTOR_SQL.replace(
    "ORDER BY c.embedding <=> $3::vector", "ORDER BY (c.embedding <=> $3::vector) + 0"
)
# Plans depend on how much this user can read, so never one generic plan for everyone.
_SETTINGS_SQL = """
SELECT set_config('hnsw.iterative_scan', 'relaxed_order', true), set_config('hnsw.ef_search', '100', true),
  set_config('plan_cache_mode', 'force_custom_plan', true), set_config('jit', 'off', true)
"""
# Chunks with every word of a short query (a number, a name, a code), at most RARE_MAX + 1 of them.
# A query of n words has 2n - 1 nodes; one with stop words only has none and matches nothing.
_RARE_SQL = """
SELECT c.id, c.embedding <=> $3::vector AS dist FROM chunks c
  JOIN documents d ON d.id = c.document_id, plainto_tsquery('english', $4) q
WHERE c.readers && $1::text[] AND d.deleted_at IS NULL AND d.embed_model = $2
  AND numnode(q) < 2 * $5 AND c.tsv @@ q LIMIT $6
"""
_MISMATCH_SQL = """
SELECT EXISTS (SELECT 1 FROM documents d
  WHERE d.deleted_at IS NULL AND (d.embed_model < $2 OR d.embed_model > $2)  -- `<>` cannot use an index
    AND EXISTS (SELECT 1 FROM chunks c WHERE c.document_id = d.id AND c.readers && $1::text[]))
"""


def _searchable(query: str) -> bool:
    """False for an empty or punctuation-only query; too long is refused."""
    if len(query) > MAX_QUERY_CHARS:
        raise RagError("RAG_QUERY_TOO_LONG", f"query exceeds {MAX_QUERY_CHARS} characters", 400)
    return any(ch.isalnum() for ch in query)


async def search(
    conn: Any, embedder: EmbedderLike, query: str, user_id: str, k: int = DEFAULT_K
) -> list[ChunkHit]:
    if not _searchable(query):
        return []
    k = max(1, min(k, CANDIDATES))
    threshold = max_distance()
    principals = await principals_of(conn, user_id)
    if not principals:
        return []
    model = await current_embed_model(conn)
    if await conn.fetchval(_MISMATCH_SQL, principals, model):
        raise RagError("RAG_EMBED_MODEL_MISMATCH")
    (vec,) = await embedder.embed([query])
    vector = "[" + ",".join(repr(float(x)) for x in vec) + "]"
    async with conn.transaction():  # the settings last for this transaction only
        await conn.execute(_SETTINGS_SQL)
        args = (principals, model, vector, NEAR, query)
        near = await conn.fetch(_VECTOR_SQL, *args)
        if len(near) < CANDIDATES:
            near = await conn.fetch(_EXACT_SQL, *args)
        rare = await conn.fetch(
            _RARE_SQL, principals, model, vector, query, RARE_WORDS, RARE_MAX + 1
        )
    if len(rare) > RARE_MAX:
        rare = []
    exact = {r["id"] for r in rare}
    vec_rows = sorted(near, key=lambda r: (r["dist"], r["id"]))[:CANDIDATES]
    vec_rows = [r for r in vec_rows if r["dist"] <= threshold]
    text_rows = (
        sorted(rare, key=lambda r: (r["dist"], r["id"]))
        or sorted(
            (r for r in near if r["matched"] and r["dist"] <= threshold + TEXT_EXTRA),
            key=lambda r: (-r["rank"], r["id"]),
        )[:CANDIDATES]
    )
    dist = {r["id"]: float(r["dist"]) for r in [*text_rows, *vec_rows]}
    if not dist:
        return []
    cutoff = min(dist.values()) + RELATIVE_MARGIN
    by_vec = [r["id"] for r in vec_rows if dist[r["id"]] <= cutoff]
    by_text = [r["id"] for r in text_rows if r["id"] in exact or dist[r["id"]] <= cutoff]
    scores = _rrf_scores([by_vec, by_text])
    top = sorted(scores, key=lambda i: -scores[i])[:k]
    if not top:
        return []
    rows = {
        r["id"]: r
        for r in await conn.fetch(
            "SELECT c.id, c.document_id, d.title, d.uri FROM chunks c "
            "JOIN documents d ON d.id = c.document_id WHERE c.id = ANY($1::text[])",
            top,
        )
    }
    return [
        ChunkHit(i, rows[i]["document_id"], rows[i]["title"] or "", rows[i]["uri"], scores[i])
        for i in top
    ]


class _Embed:
    def __init__(self, fn: Callable[[list[str]], Awaitable[list[list[float]]]]) -> None:
        self._fn = fn

    async def embed(self, texts: list[str]) -> list[list[float]]:
        return await self._fn(texts)


class PoolRagSearch:
    """The executor's `rag.search` runner: chunk ids only (the firewall reads content and labels)."""

    def __init__(
        self,
        pool: Any,
        embed_fn: Callable[[], Callable[[list[str]], Awaitable[list[list[float]]]] | None],
    ) -> None:
        self._pool = pool
        self._embed_fn = embed_fn  # the gateway embedder, or None when its key is not set

    async def chunk_ids(self, user_id: str, query: str) -> list[str]:
        embed = self._embed_fn()
        if embed is None:
            raise RagError("EMBEDDER_UNAVAILABLE", "no embedder key is configured", 503)
        if not _searchable(query):
            return []
        vectors = await embed([query])  # before a connection is taken: the model is the slow part

        async def ready(_texts: list[str]) -> list[list[float]]:
            return vectors

        async with self._pool.acquire() as conn:
            hits = await search(conn, _Embed(ready), query, user_id)
        return [h.chunk_id for h in hits]
