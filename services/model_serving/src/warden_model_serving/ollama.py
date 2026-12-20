import asyncio
import logging
import time
from typing import Any

import httpx
from warden_common.errors import WardenError

from warden_model_serving.registry import ServedModel
from warden_model_serving.tags import normalize_tag

log = logging.getLogger(__name__)

CONNECT_TIMEOUT_S = 2.0
CONTEXT_TTL_S = 10.0
GET_TIMEOUT_S = 2.0


def _unavailable(e: Exception) -> WardenError:
    # the client only sees a generic 503; keep the cause (type, e.g. ReadTimeout) in the log
    log.warning("ollama unavailable: %s: %s", type(e).__name__, e)
    return WardenError("OLLAMA_UNAVAILABLE", "ollama is not reachable", 503)


class OllamaClient:
    def __init__(self, base_url: str, timeout_s: float = 120.0) -> None:
        self._base = base_url.rstrip("/")
        self._timeout = timeout_s
        self._ctx: dict[str, tuple[int, float]] = {}  # normalized tag -> (context_length, seen_at)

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
            raise WardenError(
                "OLLAMA_REJECTED", f"ollama rejected the request ({r.status_code})", r.status_code
            )
        try:
            out: dict[str, Any] = r.json()
        except ValueError as e:
            raise WardenError("OLLAMA_ERROR", "ollama returned a non-JSON body", 502) from e
        return out

    async def chat(self, body: dict[str, Any]) -> dict[str, Any]:
        # no hidden reasoning: plans, extracts and labels are short structured replies (a thinking model
        # would spend max_tokens on it); models without thinking ignore this
        return await self._post("/v1/chat/completions", {**body, "reasoning_effort": "none"})

    async def embeddings(self, body: dict[str, Any]) -> dict[str, Any]:
        return await self._post("/v1/embeddings", body)

    async def _get(self, path: str) -> dict[str, Any]:
        try:
            async with asyncio.timeout(GET_TIMEOUT_S):
                async with httpx.AsyncClient(timeout=httpx.Timeout(GET_TIMEOUT_S)) as c:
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
        out = [m for m in models if isinstance(m, dict)]
        now = time.monotonic()
        for m in out:  # every /api/ps (incl. the refresh loop) refreshes the context-length cache
            name, ctx = m.get("model") or m.get("name"), m.get("context_length")
            if isinstance(name, str) and isinstance(ctx, int) and ctx > 0:
                self._ctx[normalize_tag(name)] = (ctx, now)
        return out

    async def context_length(self, tag: str) -> int | None:
        """Context window the model is loaded with (None: not reported by this Ollama)."""
        key = normalize_tag(tag)
        hit = self._ctx.get(key)
        if hit is None or time.monotonic() - hit[1] > CONTEXT_TTL_S:
            await self.ps()
            hit = self._ctx.get(key)
        return hit[0] if hit else None

    async def warm(self, m: ServedModel) -> None:
        if "embedder" in m.roles:
            await self._post(
                "/api/embed", {"model": m.model_tag, "input": "warm", "keep_alive": m.keep_alive}
            )
        else:
            await self._post("/api/generate", {"model": m.model_tag, "keep_alive": m.keep_alive})
