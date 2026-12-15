import asyncio
from typing import Any

import httpx
from warden_common.errors import WardenError

from warden_model_serving.registry import ServedModel
from warden_model_serving.tags import normalize_tag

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

    async def _get(self, path: str) -> dict[str, Any]:
        try:
            async with asyncio.timeout(VERSION_TIMEOUT_S):
                async with httpx.AsyncClient(timeout=httpx.Timeout(VERSION_TIMEOUT_S)) as c:
                    r = await c.get(f"{self._base}{path}")
        except (httpx.HTTPError, TimeoutError) as e:
            raise _unavailable(e) from e
        if r.status_code >= 400:
            raise WardenError("OLLAMA_ERROR", f"ollama returned {r.status_code}", 502)
        try:
            out: dict[str, Any] = r.json()
        except ValueError as e:
            raise WardenError("OLLAMA_ERROR", "ollama returned a non-JSON body", 502) from e
        return out

    async def tags(self) -> dict[str, str]:
        """Pulled models: normalized tag -> digest (as reported by Ollama)."""
        body = await self._get("/api/tags")
        try:
            return {normalize_tag(m["name"]): str(m["digest"]) for m in body.get("models", [])}
        except (KeyError, TypeError, ValueError) as e:
            raise WardenError("OLLAMA_ERROR", "unexpected /api/tags body", 502) from e

    async def ps(self) -> list[dict[str, Any]]:
        """Models currently loaded in memory."""
        body = await self._get("/api/ps")
        models = body.get("models", [])
        if not isinstance(models, list):
            raise WardenError("OLLAMA_ERROR", "unexpected /api/ps body", 502)
        return [m for m in models if isinstance(m, dict)]

    async def warm(self, m: ServedModel) -> None:
        if "embedder" in m.roles:
            await self._post(
                "/api/embed", {"model": m.model_tag, "input": "warm", "keep_alive": m.keep_alive}
            )
        else:
            await self._post("/api/generate", {"model": m.model_tag, "keep_alive": m.keep_alive})
