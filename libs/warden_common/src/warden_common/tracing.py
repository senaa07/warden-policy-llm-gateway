"""Langfuse client (v3+, OTel based) with masking of confidential data and secrets."""

import contextlib
import logging
import re
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any
from urllib.parse import urlsplit

import httpx
from langfuse import Langfuse, propagate_attributes
from opentelemetry import trace as otel_trace
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

log = logging.getLogger(__name__)
_TAGS_ATTR = "langfuse.trace.tags"
_TRACE_META = "langfuse.trace.metadata."
_TRACEPARENT_RE = re.compile(r"00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}")
_MASKED_LEVELS = {"confidential", "restricted"}
_SECRET_RE = re.compile(
    r"Bearer\s+\S+|\bsk-[\w-]+|\beyJ[\w-]+\.[\w-]+\.[\w-]+",
)


def mask_value(data: Any, **_: Any) -> Any:
    """Langfuse `mask` callback: recursively redact confidential content and secrets."""
    if isinstance(data, dict):
        out = {k: mask_value(v) for k, v in data.items()}
        if data.get("confidentiality") in _MASKED_LEVELS and "content" in data:
            out["content"] = "[masked]"
        return out
    if isinstance(data, list):
        return [mask_value(v) for v in data]
    if isinstance(data, tuple):
        return tuple(mask_value(v) for v in data)
    if isinstance(data, str):
        return _SECRET_RE.sub("[secret]", data)
    return data


class LangfuseSettings(BaseSettings):
    """Langfuse-only env; deliberately independent of CommonSettings (no service secret)."""

    model_config = SettingsConfigDict(extra="ignore", populate_by_name=True)

    host: str = Field(default="", validation_alias="LANGFUSE_HOST")
    public_key: str = Field(default="", validation_alias="LANGFUSE_PUBLIC_KEY")
    secret_key: str = Field(default="", validation_alias="LANGFUSE_SECRET_KEY")

    @property
    def cloud_host(self) -> bool:
        """Langfuse Cloud: never allowed (ADR-0028, nothing leaves the machine)."""
        raw = self.host.strip()
        if "//" not in raw:  # a scheme-less host parses as a path: give it a scheme first
            raw = "//" + raw
        return (urlsplit(raw).hostname or "").rstrip(".").lower().endswith("langfuse.com")

    @property
    def configured(self) -> bool:
        """Keys AND a host, like the Go firewall; there is no default host (the SDK's own default
        is the public cloud) and a cloud host never counts."""
        return bool(self.public_key and self.secret_key and self.host) and not self.cloud_host


def tracing_enabled() -> bool:
    """Whether spans are exported at all (keys and a local host): trace-only reads are skipped
    when not."""
    return LangfuseSettings().configured


@lru_cache(maxsize=1)
def get_langfuse() -> Langfuse:
    """Singleton client. Without keys and a local host, or with a cloud host, it is disabled and
    every call is a no-op."""
    s = LangfuseSettings()
    if s.cloud_host:
        log.warning("LANGFUSE_HOST is Langfuse Cloud: tracing disabled (ADR-0028)")
    if not s.configured:
        return Langfuse(tracing_enabled=False, mask=mask_value)
    return Langfuse(
        public_key=s.public_key,
        secret_key=s.secret_key,
        base_url=s.host,  # explicit: wins over a stray LANGFUSE_BASE_URL
        mask=mask_value,
    )


_STABLE_CODE = re.compile(r"[A-Z][A-Z0-9_]{1,63}")


def _error_label(e: BaseException) -> str:
    """What a span says about an exception: its stable error code when it has one (WardenError,
    RunStop), else its class name. Never its message or stack."""
    code = getattr(e, "code", None)
    return code if isinstance(code, str) and _STABLE_CODE.fullmatch(code) else type(e).__name__


@contextmanager
def observation(
    name: str, trace_id: str | None = None, parent_span_id: str | None = None, **kw: Any
) -> Iterator[Any]:
    """`start_as_current_observation` that exports only the exception's class, never its message
    or stack (those can carry content): the exception is caught outside the OTel span and
    re-raised after it closed. `trace_id` continues an existing trace; `parent_span_id` hangs the
    span under a span of another process (a W3C traceparent)."""
    if trace_id:
        kw["trace_context"] = {"trace_id": trace_id}
        if parent_span_id:
            kw["trace_context"]["parent_span_id"] = parent_span_id
    err: BaseException | None = None
    with get_langfuse().start_as_current_observation(name=name, **kw) as inner:
        try:
            yield inner
        except BaseException as e:  # noqa: BLE001 - re-raised below
            err = e
            inner.update(level="ERROR", status_message=_error_label(e))
    if err is not None:
        raise err


def parse_traceparent(header: str | None) -> tuple[str, str] | None:
    """(trace_id, span_id) of a W3C traceparent, or None when absent or malformed."""
    m = _TRACEPARENT_RE.fullmatch((header or "").strip().lower())
    if not m or set(m[1]) == {"0"} or set(m[2]) == {"0"}:
        return None
    return m[1], m[2]


def current_ids() -> tuple[str, str] | None:
    """(trace_id, observation_id) of the active span; None when tracing is off or none is active.
    Never raises: tracing is best effort."""
    if otel_trace.get_current_span() is otel_trace.INVALID_SPAN:
        return None  # asked outside any span: langfuse would log an error for every such call
    try:
        lf = get_langfuse()
        trace, obs = lf.get_current_trace_id(), lf.get_current_observation_id()
    except Exception:  # noqa: BLE001
        return None
    return (trace, obs) if trace and obs and set(trace) != {"0"} else None


def llm_trace_meta(generation: str, standalone: str | None = None) -> dict[str, str]:
    """LiteLLM request metadata that nests a gateway call under the active span (the step that
    made it) as a generation called `generation`. Outside any span: {} (the gateway then keeps its
    own trace), or, when `standalone` is given, a trace of that name. Ids and labels only."""
    ids = current_ids()
    if ids is not None:
        return {
            "existing_trace_id": ids[0],
            "parent_observation_id": ids[1],
            "generation_name": generation,
        }
    return {"trace_name": standalone, "generation_name": generation} if standalone else {}


def traceparent_headers() -> dict[str, str]:
    """`traceparent` of the active span (W3C), so another service's spans join this trace."""
    ids = current_ids()
    return {"traceparent": f"00-{ids[0]}-{ids[1]}-01"} if ids else {}


@contextmanager
def run_trace(
    name: str,
    user_id: str,
    session_id: str,
    tags: list[str],
    trace_id: str | None = None,
    metadata: dict[str, str] | None = None,
) -> Iterator[Any]:
    """Root observation of a run: names the trace and sets its user, session, tags and metadata
    for every span below. `user_id` must come from Warden's own run record. Tags and metadata are
    labels only (agent, planner alias, policy version)."""
    with (
        propagate_attributes(
            trace_name=name[:200],
            user_id=user_id[:200],
            session_id=session_id[:200],
            tags=[t[:200] for t in tags],
            metadata={k[:50]: str(v)[:200] for k, v in (metadata or {}).items()} or None,
        ),
        observation(name, trace_id=trace_id) as span,
    ):
        yield span


def add_trace_tag(span: Any, tag: str) -> None:
    """Add a tag (e.g. the final status) to the span's trace after the fact; best effort."""
    add_trace_tags(span, [tag])


def add_trace_tags(span: Any, tags: list[str]) -> None:
    with contextlib.suppress(Exception):
        old = list(getattr(span._otel_span, "attributes", {}).get(_TAGS_ATTR, ()))
        new = [t[:200] for t in tags if t[:200] not in old]
        span._otel_span.set_attribute(_TAGS_ATTR, [*old, *new])


def set_trace_metadata(span: Any, meta: dict[str, Any]) -> None:
    """Trace-level metadata known only at the end of the run (counts, final status); labels and
    numbers only. Best effort."""
    with contextlib.suppress(Exception):
        for k, v in meta.items():
            span._otel_span.set_attribute(_TRACE_META + k[:50], str(v)[:200])


def flag_trace(span: Any, level: str, message: str) -> None:
    """Mark the run's root observation WARNING or ERROR with a status message. Best effort."""
    with contextlib.suppress(Exception):
        if level in ("WARNING", "ERROR"):
            span.update(level=level, status_message=message[:200])


async def score_outcome(trace_id: str, outcome: str) -> None:
    """Score the trace `policy_outcome` (categorical: allowed | approval | blocked | failed).

    Posted to the ingestion API directly: the SDK's own score call uses an endpoint shape the
    pinned self-hosted server (3.x) rejects. Local host only (never the cloud), short timeout, and
    every failure is swallowed: Langfuse being down or slow changes nothing."""
    with contextlib.suppress(Exception):
        cfg = LangfuseSettings()
        if not cfg.configured or set(trace_id) == {"0"}:
            return
        body = {
            "batch": [
                {
                    "id": uuid.uuid4().hex,
                    "type": "score-create",
                    "timestamp": datetime.now(UTC).isoformat(),
                    "body": {
                        # one score per trace: a later segment of a resumed run replaces it
                        "id": f"{trace_id}-policy_outcome",
                        "traceId": trace_id,
                        "name": "policy_outcome",
                        "value": outcome,
                        "dataType": "CATEGORICAL",
                    },
                }
            ]
        }
        async with httpx.AsyncClient(timeout=2.0) as client:
            await client.post(
                cfg.host.rstrip("/") + "/api/public/ingestion",
                json=body,
                auth=(cfg.public_key, cfg.secret_key),
            )
