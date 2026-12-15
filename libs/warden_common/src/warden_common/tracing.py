"""Langfuse client (v3+, OTel based) with masking of confidential data and secrets."""

import re
from functools import lru_cache
from typing import Any

from langfuse import Langfuse
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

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
    def configured(self) -> bool:
        return bool(self.public_key and self.secret_key)


@lru_cache(maxsize=1)
def get_langfuse() -> Langfuse:
    """Singleton client. With no keys set the client is disabled and every call is a no-op."""
    s = LangfuseSettings()
    if not s.configured:
        return Langfuse(tracing_enabled=False, mask=mask_value)
    return Langfuse(
        public_key=s.public_key,
        secret_key=s.secret_key,
        host=s.host or None,
        mask=mask_value,
    )
