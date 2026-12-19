"""LiteLLM policy hooks: no tools for extractor/embedder/classifier, confidential data never to Claude,
Claude usage cap, and `llm_calls` accounting. Fail closed."""

import asyncio
import contextlib
import os
import re
import secrets
from datetime import timedelta
from typing import Any

import asyncpg
import redis.asyncio
from fastapi import HTTPException
from litellm.integrations.custom_logger import CustomLogger

from . import llm_calls
from .errors import GatewayError
from .usage_cap import UsageCap

_NO_TOOLS_KEYS = {"extractor", "embedder", "classifier"}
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
_KNOWN_CODES = {
    "CLAUDE_TOOL_USE_FORBIDDEN", "CLAUDE_AUTH_MISSING", "CLAUDE_UPSTREAM_ERROR",
    "CLAUDE_BAD_ENVELOPE", "BUDGET_EXCEEDED", "CONFIDENTIAL_TO_CLOUD",
}  # fmt: skip


def _chain(exc: BaseException | None) -> list[BaseException]:
    out: list[BaseException] = []
    while exc is not None and exc not in out:
        out.append(exc)
        exc = exc.__cause__ or exc.__context__
    return out


def find_gateway_error(exc: BaseException | None) -> GatewayError | None:
    return next((e for e in _chain(exc) if isinstance(e, GatewayError)), None)


def reshape(exc: BaseException, claude: bool = False) -> HTTPException | None:
    """Turn a (possibly litellm-wrapped) error into {"code","message"} with its status.

    Codes are only taken from a GatewayError in the chain, or (Claude routes only) from the
    "CODE: text" prefix; any other error with a status keeps it under a generic code.
    """
    if isinstance(exc, HTTPException):
        return None
    ge = find_gateway_error(exc)
    if ge is not None:
        return HTTPException(ge.status, {"code": ge.code, "message": ge.detail})
    status = getattr(exc, "status_code", None)
    if not isinstance(status, int):
        return None
    text = str(exc)
    m = _CODE_RE.search(text)
    if claude and m and m.group(1) in _KNOWN_CODES:
        return HTTPException(
            status, {"code": m.group(1), "message": text.split(f"{m.group(1)}: ", 1)[1]}
        )
    return HTTPException(status, {"code": "UPSTREAM_ERROR", "message": text})


_TRACE_ID = re.compile(r"[0-9a-f]{32}")
_SPAN_ID = re.compile(r"[0-9a-f]{16}")
_TRACEPARENT = re.compile(r"00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}")
SERVED_MODEL_HEADER = "x-warden-served-model"
_LABELS = {  # what a call is, by the key that made it (the generation's default name)
    "classifier": "firewall · classify",
    "extractor": "extract",
    "embedder": "embed",
    "planner": "plan",
    "judge": "judge",
    "baseline": "baseline",
}


# LiteLLM's Langfuse metadata keys a caller could use to rename, move or tag traces. The api sends
# only the trace-linking ones (existing_trace_id, parent_observation_id, generation_name,
# trace_name); everything else here is dropped before the call is logged.
_LANGFUSE_KEYS = (
    "trace_id", "trace_user_id", "trace_session_id", "session_id", "tags", "update_trace_keys", "generation_id",
    "trace_release", "trace_version", "trace_metadata", "version", "release", "debug_langfuse",
    "langfuse_prompt", "prompt", "trace_input", "trace_output", "mask_input", "mask_output",
    "langfuse_public_key", "langfuse_secret", "langfuse_secret_key", "langfuse_host",
)  # fmt: skip
_NAME = re.compile(r"[A-Za-z0-9 _.·→$:-]{1,60}")
_RUN_ID = re.compile(r"run_[0-9a-f]{8,32}")
_USER_ID = re.compile(r"[A-Za-z0-9_.:@-]{1,64}")
SERVED_MODEL = re.compile(r"[A-Za-z0-9._:/-]{1,100}")


def scrub_metadata(data: dict[str, Any]) -> None:
    """Trust boundary: `warden_model` is the logging hook's alone (it becomes llm_calls.model), and
    caller-set Langfuse control keys are dropped. Names the api sends must be short plain labels."""
    meta = data.get("metadata")
    if not isinstance(meta, dict):
        return
    meta.pop("warden_model", None)
    for k in _LANGFUSE_KEYS:
        meta.pop(k, None)
    for k in ("generation_name", "trace_name"):
        if k in meta and not (isinstance(meta[k], str) and _NAME.fullmatch(meta[k])):
            meta.pop(k)


def nest_in_trace(data: dict[str, Any], alias: str | None, claude: bool) -> None:
    """Make the call's Langfuse generation a child of the step that made it, never a trace of its
    own. Ids come from request metadata (the api) or a W3C traceparent header (the firewall); both
    are checked, a bad one is ignored. Labels and ids only: tracing never changes a decision."""
    meta = data.get("metadata")
    if not isinstance(meta, dict):
        meta = data["metadata"] = {}
    headers = (data.get("proxy_server_request") or {}).get("headers") or {}
    m = _TRACEPARENT.fullmatch(str(headers.get("traceparent", "")).strip().lower())
    trace = meta.get("existing_trace_id")
    parent = meta.get("parent_observation_id")
    if not (isinstance(trace, str) and _TRACE_ID.fullmatch(trace)) and m:
        trace, parent = m[1], m[2]
    if isinstance(trace, str) and _TRACE_ID.fullmatch(trace):
        if not (isinstance(parent, str) and _SPAN_ID.fullmatch(parent)):
            meta.pop("parent_observation_id", None)
            parent = None
        meta["existing_trace_id"] = trace
        if parent:
            meta["parent_observation_id"] = parent
        meta.setdefault("generation_name", _LABELS.get(alias or "", alias or "llm call"))
        if not claude:  # local model: its span (model-serving) nests under this generation
            gen = secrets.token_hex(8)
            meta["generation_id"] = gen
            extra = data.get("extra_headers")
            data["extra_headers"] = {
                **(extra if isinstance(extra, dict) else {}),
                "traceparent": f"00-{trace}-{gen}-01",
            }
        return
    for k in ("existing_trace_id", "parent_observation_id"):
        meta.pop(k, None)  # malformed ids: a trace of its own, as before
    label = _LABELS.get(alias or "", alias or "llm call")
    meta.setdefault("trace_name", f"gateway · {label}")
    meta.setdefault("generation_name", label)


def display_model(model: str, role: str, served: str | None, claude: bool = False) -> str:
    """The model as shown on a generation: `local/<served model> (<role>)` for a local call,
    `claude-max/<model> (Claude Max)` for a Claude call (the slash makes LiteLLM's Langfuse logger
    use it). Empty when nothing better than `model` is known."""
    if claude:
        return f"claude-max/{model.removeprefix('claude-max/')} (Claude Max)"
    return f"local/{served} ({role})" if served else ""


def served_model(result: Any) -> str | None:
    """The approved model that answered, from model-serving's response header as LiteLLM keeps it."""
    hidden = getattr(result, "_hidden_params", None)
    headers = hidden.get("additional_headers") if isinstance(hidden, dict) else None
    for k, v in (headers or {}).items():
        if str(k).lower().endswith(SERVED_MODEL_HEADER) and isinstance(v, str) and v:
            return v if SERVED_MODEL.fullmatch(v) else None
    return None


class WardenHooks(CustomLogger):
    def __init__(self) -> None:
        super().__init__()
        self.cap: UsageCap | None = None
        self.pool: asyncpg.Pool | None = None
        self._users: dict[str, str] = {}  # run id -> user, for trace attribution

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
            raise HTTPException(e.status, {"code": e.code, "message": e.detail}) from e
        scrub_metadata(data)
        with contextlib.suppress(Exception):  # tracing is best effort, never a reason to refuse
            nest_in_trace(
                data,
                getattr(user_api_key_dict, "key_alias", None),
                is_claude_route(data.get("model")),
            )
        with contextlib.suppress(Exception):
            await self._attribute(data)
        return data

    async def _attribute(self, data: dict[str, Any]) -> None:
        """Attribute the call's generation to the run's user: read from Warden's own run record
        (never from the caller), so a caller cannot name a user. Only for calls already nested in
        a trace; the gateway sets LiteLLM's update_trace_keys itself."""
        meta = data.get("metadata")
        if not isinstance(meta, dict) or "existing_trace_id" not in meta:
            return
        run_id = meta.get("run_id")
        if not (isinstance(run_id, str) and _RUN_ID.fullmatch(run_id)):
            return
        user = self._users.get(run_id)
        if user is None:
            async with asyncio.timeout(1):
                user = await (await self._pool()).fetchval(
                    "SELECT user_id FROM runs WHERE id = $1", run_id
                )
            if not (isinstance(user, str) and _USER_ID.fullmatch(user)):
                return
            if len(self._users) > 1000:
                self._users.clear()
            self._users[run_id] = user
        meta["trace_user_id"], meta["trace_session_id"] = user, run_id
        meta["update_trace_keys"] = ["trace_user_id", "trace_session_id"]

    async def async_logging_hook(
        self, kwargs: dict[str, Any], result: Any, call_type: str
    ) -> tuple[dict[str, Any], Any]:
        """Show the real model on the logged Langfuse generation only: LiteLLM's Langfuse logger
        reads `metadata.deployment` ahead of `model`, so `kwargs["model"]` (read by every other
        callback: spend log, cost) and the llm_calls row keep the route model."""
        with contextlib.suppress(Exception):  # logging only
            model = str(kwargs.get("model") or "")
            meta = (kwargs.get("litellm_params") or {}).get("metadata")
            if isinstance(meta, dict):
                role = model.rsplit("/", 1)[-1]
                group = str(meta.get("model_group") or "")
                claude = (
                    is_claude_route(model)
                    or is_claude_route(group)
                    or (kwargs.get("custom_llm_provider") == "claude-max")
                )
                shown = display_model(model, role, served_model(result), claude)
                if shown:
                    meta["deployment"] = shown
        return kwargs, result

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
        return reshape(original_exception, is_claude_route(request_data.get("model")))

    async def _log(
        self, kwargs: dict[str, Any], resp: Any, start: Any, end: Any, failed: bool = False
    ) -> None:
        if failed:
            exc = kwargs.get("exception")
            # pre-call-hook rejections (HTTPException) never reached a provider: don't count them
            if isinstance(exc, HTTPException):
                return
            ge = find_gateway_error(exc)
            if ge is not None and not ge.dispatched:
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
