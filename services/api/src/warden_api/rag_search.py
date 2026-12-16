"""Hybrid retrieval over `chunks`: cosine top-20 + full-text top-20, RRF (k=60), top-k.

The readers filter and the soft-delete filter are in the SQL of both rankings, so a row the user
cannot read is never fetched. Chunks whose document was embedded with another model than the
current approved embedder are excluded in SQL (never ranked lower); if any readable document is in
that state the search is refused (RAG_EMBED_MODEL_MISMATCH) instead of silently returning fewer
results. Hits carry no content: the firewall reads content and labels itself.
"""

from dataclasses import dataclass
from typing import Any, Protocol

from warden_common.embedder import current_embed_model
from warden_common.errors import WardenError

CANDIDATES = 20
RRF_K = 60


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


async def principals_of(conn: Any, user_id: str) -> list[str]:
    rows = await conn.fetch("SELECT group_id FROM group_members WHERE member_id = $1", user_id)
    return [user_id, *sorted(r["group_id"] for r in rows)]


_VECTOR_SQL = """
SELECT c.id FROM chunks c JOIN documents d ON d.id = c.document_id
WHERE c.readers && $1::text[] AND d.deleted_at IS NULL AND d.embed_model = $2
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
    model = await current_embed_model(conn)
    principals = await principals_of(conn, user_id)
    if await conn.fetchval(_MISMATCH_SQL, principals, model):
        raise RagError("RAG_EMBED_MODEL_MISMATCH")
    (vec,) = await embedder.embed([query])
    vector = "[" + ",".join(repr(float(x)) for x in vec) + "]"
    by_vec = [r["id"] for r in await conn.fetch(_VECTOR_SQL, principals, model, vector, CANDIDATES)]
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
