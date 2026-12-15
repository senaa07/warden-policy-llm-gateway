"""LiteLLM policy hooks: no tools for extractor/embedder, confidential data never to Claude,
Claude usage cap, and `llm_calls` accounting. Fail closed."""

import os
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


class WardenHooks(CustomLogger):
    def __init__(self) -> None:
        super().__init__()
        self.cap: UsageCap | None = None
        self.pool: asyncpg.Pool | None = None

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
        if alias in _NO_TOOLS_KEYS and data.get("tools"):
            raise GatewayError(403, "TOOLS_NOT_ALLOWED", f"{alias} may not use tools")
        if not is_claude_route(data.get("model")):
            return
        max_conf = (data.get("metadata") or {}).get("max_conf") or "restricted"  # fail closed
        if max_conf not in _CLOUD_OK:
            raise GatewayError(403, "CONFIDENTIAL_TO_CLOUD", "data may not be sent to Claude")
        await self._cap().check()

    async def _log(self, kwargs: dict[str, Any], resp: Any, start: Any, end: Any) -> None:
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
        await self._log(kwargs, None, start_time, end_time)


proxy_hooks = WardenHooks()
