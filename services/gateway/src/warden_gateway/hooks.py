"""LiteLLM policy hooks: no tools for extractor/embedder, confidential data never to Claude,
Claude usage cap, and `llm_calls` accounting. Fail closed."""

import os
import re
from datetime import timedelta
from typing import Any

import asyncpg
import redis.asyncio
from fastapi import HTTPException
from litellm.integrations.custom_logger import CustomLogger

from . import llm_calls
from .errors import GatewayError
from .usage_cap import UsageCap

_NO_TOOLS_KEYS = {"extractor", "embedder"}
_NOT_DISPATCHED = {"CONFIDENTIAL_TO_CLOUD", "BUDGET_EXCEEDED", "CLAUDE_AUTH_MISSING"}
_CLOUD_OK = {"public", "internal"}


def _routes() -> set[str]:
    raw = os.environ.get("WARDEN_CLAUDE_ROUTES", "planner,judge,baseline")
    return {r.strip() for r in raw.split(",") if r.strip()}


def is_claude_route(model: object) -> bool:
    m = str(model or "")
    return m.startswith("claude-max/") or m in _routes()


def _ms(start: Any, end: Any) -> int:
    d = end - start
    return int(
        (d if isinstance(d, timedelta) else timedelta(seconds=float(d))).total_seconds() * 1000
    )


_CODE_RE = re.compile(r"\b([A-Z][A-Z_]{3,}[A-Z]): ")


def reshape(exc: BaseException) -> HTTPException | None:
    """Turn a (possibly litellm-wrapped) GatewayError into {"code","message"} with its status."""
    if isinstance(exc, HTTPException):
        return None
    if isinstance(exc, GatewayError):
        return HTTPException(exc.status, {"code": exc.code, "message": exc.detail})
    status = getattr(exc, "status_code", None)
    m = _CODE_RE.search(str(exc))
    if isinstance(status, int) and m and m.group(1) in _KNOWN_CODES:
        text = str(exc).split(f"{m.group(1)}: ", 1)[1]
        return HTTPException(status, {"code": m.group(1), "message": text})
    return None


_KNOWN_CODES = {
    "CLAUDE_TOOL_USE_FORBIDDEN", "CLAUDE_AUTH_MISSING", "CLAUDE_UPSTREAM_ERROR",
    "CLAUDE_BAD_ENVELOPE", "BUDGET_EXCEEDED", "CONFIDENTIAL_TO_CLOUD", "TOOLS_NOT_ALLOWED",
}  # fmt: skip


class WardenHooks(CustomLogger):
    def __init__(self) -> None:
        super().__init__()
        self.cap: UsageCap | None = None
        self.pool: asyncpg.Pool | None = None

    def cap_or_default(self) -> UsageCap:
        return self._cap()

    def _cap(self) -> UsageCap:
        if self.cap is None:
            self.cap = UsageCap(
                redis.asyncio.from_url(os.environ["REDIS_URL"]),
                int(os.environ.get("WARDEN_CLAUDE_MAX_CALLS_PER_5H", "50")),
                int(os.environ.get("WARDEN_CLAUDE_MAX_TOKENS_PER_DAY", "500000")),
            )
        return self.cap

    async def _pool(self) -> asyncpg.Pool:
        if self.pool is None:
            self.pool = await asyncpg.create_pool(os.environ["WARDEN_DATABASE_URL"])
        return self.pool

    async def async_pre_call_hook(
        self, user_api_key_dict: Any, cache: Any, data: dict[str, Any], call_type: Any
    ) -> dict[str, Any]:
        try:
            await self._enforce(user_api_key_dict, data)
        except GatewayError as e:
            raise HTTPException(e.status, {"code": e.code, "message": e.message}) from e
        return data

    async def _enforce(self, key: Any, data: dict[str, Any]) -> None:
        alias = getattr(key, "key_alias", None)
        if alias in _NO_TOOLS_KEYS and any(
            data.get(k) for k in ("tools", "functions", "tool_choice", "function_call")
        ):
            raise GatewayError(403, "TOOLS_NOT_ALLOWED", f"{alias} may not use tools")
        if not is_claude_route(data.get("model")):
            return
        max_conf = (data.get("metadata") or {}).get("max_conf") or "restricted"  # fail closed
        if max_conf not in _CLOUD_OK:
            raise GatewayError(403, "CONFIDENTIAL_TO_CLOUD", "data may not be sent to Claude")
        await self._cap().check()

    async def async_post_call_failure_hook(
        self,
        request_data: dict[str, Any],
        original_exception: Exception,
        user_api_key_dict: Any,
        traceback_str: str | None = None,
    ) -> HTTPException | None:
        return reshape(original_exception)

    async def _log(
        self, kwargs: dict[str, Any], resp: Any, start: Any, end: Any, failed: bool = False
    ) -> None:
        if failed:
            exc = kwargs.get("exception")
            # pre-call-hook rejections (HTTPException) never reached a provider: don't count them
            if isinstance(exc, HTTPException):
                return
            shaped = reshape(exc) if exc is not None else None
            if shaped is not None and shaped.detail["code"] in _NOT_DISPATCHED:  # type: ignore[index]
                return
        meta = (kwargs.get("litellm_params") or {}).get("metadata") or {}
        model = str(kwargs.get("model") or "")
        group = str(meta.get("model_group") or "")
        claude = is_claude_route(model) or is_claude_route(group)
        usage = getattr(resp, "usage", None)
        inp = int(getattr(usage, "prompt_tokens", 0) or 0)
        out = int(getattr(usage, "completion_tokens", 0) or 0)
        if claude:
            await self._cap().record(inp + out)
        await llm_calls.insert(
            await self._pool(),
            run_id=meta.get("run_id"),
            role=str(meta.get("user_api_key_alias") or group or "unknown"),
            provider="claude-max" if claude else "ollama",
            model=model,
            input_tokens=inp,
            output_tokens=out,
            latency_ms=_ms(start, end),
        )

    async def async_log_success_event(
        self, kwargs: Any, response_obj: Any, start_time: Any, end_time: Any
    ) -> None:
        await self._log(kwargs, response_obj, start_time, end_time)

    async def async_log_failure_event(
        self, kwargs: Any, response_obj: Any, start_time: Any, end_time: Any
    ) -> None:
        await self._log(kwargs, None, start_time, end_time, failed=True)


proxy_hooks = WardenHooks()
