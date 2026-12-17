"""Langfuse client (v3+, OTel based) with masking of confidential data and secrets."""

import logging
import re
from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache
from typing import Any
from urllib.parse import urlsplit

from langfuse import Langfuse
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

log = logging.getLogger(__name__)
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


@contextmanager
def observation(name: str, trace_id: str | None = None, **kw: Any) -> Iterator[Any]:
    """`start_as_current_observation` that exports only the exception's class, never its message
    or stack (those can carry content): the exception is caught outside the OTel span and
    re-raised after it closed. `trace_id` continues an existing trace."""
    if trace_id:
        kw["trace_context"] = {"trace_id": trace_id}
    err: BaseException | None = None
    with get_langfuse().start_as_current_observation(name=name, **kw) as inner:
        try:
            yield inner
        except BaseException as e:  # noqa: BLE001 - re-raised below
            err = e
            inner.update(level="ERROR", status_message=type(e).__name__)
    if err is not None:
        raise err
