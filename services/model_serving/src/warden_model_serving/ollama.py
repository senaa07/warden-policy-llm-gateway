from typing import Any

import httpx
from warden_common.errors import WardenError


def _unavailable(e: Exception) -> WardenError:
    return WardenError("OLLAMA_UNAVAILABLE", "ollama is not reachable", 503)


class OllamaClient:
    def __init__(self, base_url: str, timeout_s: float = 120.0) -> None:
        self._base = base_url.rstrip("/")
        self._timeout = timeout_s

    async def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as c:
                r = await c.post(f"{self._base}{path}", json=body)
        except httpx.HTTPError as e:
            raise _unavailable(e) from e
        if r.status_code >= 500:
            raise WardenError("OLLAMA_ERROR", f"ollama returned {r.status_code}", 502)
        if r.status_code >= 400:
            raise WardenError("OLLAMA_REJECTED", r.text[:500], r.status_code)
        out: dict[str, Any] = r.json()
        return out

    async def version(self) -> str:
        try:
            async with httpx.AsyncClient(timeout=2.0) as c:
                r = await c.get(f"{self._base}/api/version")
                r.raise_for_status()
                return str(r.json()["version"])
        except (httpx.HTTPError, KeyError, ValueError) as e:
            raise _unavailable(e) from e

    async def chat(self, body: dict[str, Any]) -> dict[str, Any]:
        return await self._post("/v1/chat/completions", body)

    async def embeddings(self, body: dict[str, Any]) -> dict[str, Any]:
        return await self._post("/v1/embeddings", body)
