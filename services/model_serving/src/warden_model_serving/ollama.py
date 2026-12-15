import asyncio
from typing import Any

import httpx
from warden_common.errors import WardenError

CONNECT_TIMEOUT_S = 2.0
VERSION_TIMEOUT_S = 2.0


def _unavailable(e: Exception) -> WardenError:
    return WardenError("OLLAMA_UNAVAILABLE", "ollama is not reachable", 503)


class OllamaClient:
    def __init__(self, base_url: str, timeout_s: float = 120.0) -> None:
        self._base = base_url.rstrip("/")
        self._timeout = timeout_s

    async def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        try:
            timeout = httpx.Timeout(self._timeout, connect=CONNECT_TIMEOUT_S)
            async with httpx.AsyncClient(timeout=timeout) as c:
                r = await c.post(f"{self._base}{path}", json=body)
        except (httpx.HTTPError, TimeoutError) as e:
            raise _unavailable(e) from e
        if r.status_code >= 500:
            raise WardenError("OLLAMA_ERROR", f"ollama returned {r.status_code}", 502)
        if r.status_code >= 400:
            raise WardenError("OLLAMA_REJECTED", r.text[:500], r.status_code)
        try:
            out: dict[str, Any] = r.json()
        except ValueError as e:
            raise WardenError("OLLAMA_ERROR", "ollama returned a non-JSON body", 502) from e
        return out

    async def version(self) -> str:
        try:
            async with asyncio.timeout(VERSION_TIMEOUT_S):
                async with httpx.AsyncClient(timeout=httpx.Timeout(VERSION_TIMEOUT_S)) as c:
                    r = await c.get(f"{self._base}/api/version")
                    r.raise_for_status()
                    return str(r.json()["version"])
        except (httpx.HTTPError, TimeoutError, KeyError, ValueError) as e:
            raise _unavailable(e) from e

    async def chat(self, body: dict[str, Any]) -> dict[str, Any]:
        return await self._post("/v1/chat/completions", body)

    async def embeddings(self, body: dict[str, Any]) -> dict[str, Any]:
        return await self._post("/v1/embeddings", body)
