"""Embeddings through the LLM gateway `embedder` key (local model). Fails closed.

Shared by the api (query time) and warden-rag (ingest) so both embed through one path and one
model name is recorded and compared.
"""

import httpx

from warden_common.errors import WardenError


async def embed_with_model(
    base_url: str,
    key: str,
    texts: list[str],
    transport: httpx.AsyncBaseTransport | None = None,
    timeout: float = 30,
) -> tuple[list[list[float]], str]:
    """Vectors (in input order) and the `model` the gateway reports having served."""
    try:
        async with httpx.AsyncClient(timeout=timeout, transport=transport) as c:
            r = await c.post(
                f"{base_url.rstrip('/')}/v1/embeddings",
                json={"model": "embedder", "input": texts},
                headers={"Authorization": f"Bearer {key}"},
            )
    except httpx.HTTPError as e:
        raise WardenError("EMBEDDER_FAILED", f"gateway unreachable: {type(e).__name__}", 502) from e
    if r.status_code != 200:
        raise WardenError("EMBEDDER_FAILED", f"gateway returned {r.status_code}", 502)
    try:
        body = r.json()
        data = sorted(body["data"], key=lambda d: d["index"])
        out = [[float(x) for x in d["embedding"]] for d in data]
        model = body["model"]
    except (ValueError, KeyError, TypeError) as e:
        raise WardenError("EMBEDDER_FAILED", "gateway reply is malformed", 502) from e
    if len(out) != len(texts):
        raise WardenError("EMBEDDER_FAILED", "gateway returned a wrong vector count", 502)
    if not isinstance(model, str) or not model:
        raise WardenError("EMBEDDER_FAILED", "gateway reply is malformed", 502)
    return out, model


class Embedder:
    """Embeds through the gateway; `model` is the served model name from the last reply."""

    def __init__(
        self,
        base_url: str,
        key: str,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 60,
    ) -> None:
        self._base_url, self._key = base_url, key
        self._transport, self._timeout = transport, timeout
        self._model: str | None = None

    @property
    def model(self) -> str:
        if self._model is None:
            raise RuntimeError("model is known after the first embed call")
        return self._model

    async def embed(self, texts: list[str]) -> list[list[float]]:
        vectors, model = await embed_with_model(
            self._base_url, self._key, texts, self._transport, self._timeout
        )
        self._model = model
        return vectors
