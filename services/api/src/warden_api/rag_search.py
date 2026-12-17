"""Hybrid retrieval over `chunks`: cosine top-20 + full-text top-20, RRF (k=60), top-k.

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
# real corpus with nomic-embed-text: relevant queries' best hit 0.26-0.47, unrelated queries'
# best hit 0.54-0.60. A chunk that matches the text query is a candidate whatever its distance.
DEFAULT_MAX_DISTANCE = 0.50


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


_VECTOR_SQL = """
SELECT c.id FROM chunks c JOIN documents d ON d.id = c.document_id
WHERE c.readers && $1::text[] AND d.deleted_at IS NULL AND d.embed_model = $2
  AND c.embedding <=> $3::vector <= $5
ORDER BY c.embedding <=> $3::vector, c.id LIMIT $4
"""
_TEXT_SQL = """
SELECT c.id FROM chunks c JOIN documents d ON d.id = c.document_id,
     plainto_tsquery('english', $3) q
WHERE c.readers && $1::text[] AND d.deleted_at IS NULL AND d.embed_model = $2
  AND c.tsv @@ q
ORDER BY ts_rank(c.tsv, q) DESC, c.id LIMIT $4
"""
_MISMATCH_SQL = """
SELECT EXISTS (SELECT 1 FROM documents d
  WHERE d.deleted_at IS NULL AND d.embed_model <> $2
    AND EXISTS (SELECT 1 FROM chunks c WHERE c.document_id = d.id AND c.readers && $1::text[]))
"""


async def search(
    conn: Any, embedder: EmbedderLike, query: str, user_id: str, k: int = 5
) -> list[ChunkHit]:
    if not any(ch.isalnum() for ch in query):  # empty / whitespace / punctuation-only
        return []
    if len(query) > MAX_QUERY_CHARS:
        raise RagError("RAG_QUERY_TOO_LONG", f"query exceeds {MAX_QUERY_CHARS} characters", 400)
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
    by_vec = [
        r["id"]
        for r in await conn.fetch(_VECTOR_SQL, principals, model, vector, CANDIDATES, threshold)
    ]
    by_text = [r["id"] for r in await conn.fetch(_TEXT_SQL, principals, model, query, CANDIDATES)]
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
        async with self._pool.acquire() as conn:
            hits = await search(conn, _Embed(embed), query, user_id)
        return [h.chunk_id for h in hits]
