"""Embeddings through the LLM gateway `embedder` key (local model). Fails closed.

Shared by the api (query time) and warden-rag (ingest) so both embed through one path. The identity
of the embedding model is NOT the gateway's reply (LiteLLM echoes the alias `embedder`): it is the
approved `embedder` row of served_models, see current_embed_model.
"""

from typing import Any

import httpx

from warden_common.errors import WardenError


async def embed_texts(
    base_url: str,
    key: str,
    texts: list[str],
    transport: httpx.AsyncBaseTransport | None = None,
    timeout: float = 30,
    metadata: dict[str, str] | None = None,
) -> list[list[float]]:
    """Vectors in input order. `metadata` is LiteLLM request metadata (trace labels, ids only)."""
    try:
        async with httpx.AsyncClient(timeout=timeout, transport=transport) as c:
            r = await c.post(
                f"{base_url.rstrip('/')}/v1/embeddings",
                json={
                    "model": "embedder",
                    "input": texts,
                    **({"metadata": metadata} if metadata else {}),
                },
                headers={"Authorization": f"Bearer {key}"},
            )
    except httpx.HTTPError as e:
        raise WardenError("EMBEDDER_FAILED", f"gateway unreachable: {type(e).__name__}", 502) from e
    if r.status_code != 200:
        raise WardenError("EMBEDDER_FAILED", f"gateway returned {r.status_code}", 502)
    try:
        data = sorted(r.json()["data"], key=lambda d: d["index"])
        out = [[float(x) for x in d["embedding"]] for d in data]
    except (ValueError, KeyError, TypeError) as e:
        raise WardenError("EMBEDDER_FAILED", "gateway reply is malformed", 502) from e
    if len(out) != len(texts):
        raise WardenError("EMBEDDER_FAILED", "gateway returned a wrong vector count", 502)
    return out


class Embedder:
    def __init__(
        self,
        base_url: str,
        key: str,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 60,
        metadata: dict[str, str] | None = None,
    ) -> None:
        self._base_url, self._key = base_url, key
        self._transport, self._timeout = transport, timeout
        self._metadata = metadata

    async def embed(self, texts: list[str]) -> list[list[float]]:
        return await embed_texts(
            self._base_url, self._key, texts, self._transport, self._timeout, self._metadata
        )


async def current_embed_model(conn: Any) -> str:
    """`<model_tag>@<pinned_digest>` of the single approved `embedder`-role model in served_models
    (the model model-serving routes the role to). Stored per document at ingest and compared at
    query time. Raises EMBED_MODEL_UNAVAILABLE unless there is exactly one approved embedder."""
    rows = await conn.fetch(
        "SELECT model_tag, pinned_digest FROM served_models "
        "WHERE status = 'approved' AND 'embedder' = ANY(roles) ORDER BY id"
    )
    if len(rows) != 1:
        raise WardenError(
            "EMBED_MODEL_UNAVAILABLE",
            f"want exactly one approved embedder model, found {len(rows)}",
            503,
        )
    return f"{rows[0]['model_tag']}@{rows[0]['pinned_digest']}"
