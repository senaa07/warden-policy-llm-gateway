"""Langfuse client (v3+, OTel based) with masking of confidential data and secrets."""

import re
from functools import lru_cache
from typing import Any

from langfuse import Langfuse

from warden_common.settings import CommonSettings

_MASKED_LEVELS = {"confidential", "restricted"}
_SECRET_RE = re.compile(
    r"^(sk-\S+|Bearer\s+\S+|eyJ[\w-]+\.[\w-]+\.[\w-]+)$",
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
    if isinstance(data, str) and _SECRET_RE.match(data.strip()):
        return "[secret]"
    return data


@lru_cache(maxsize=1)
def get_langfuse() -> Langfuse:
    """Singleton client. With no keys set the client is disabled and every call is a no-op."""
    s = CommonSettings()
    if not (s.langfuse_public_key and s.langfuse_secret_key):
        return Langfuse(tracing_enabled=False, mask=mask_value)
    return Langfuse(
        public_key=s.langfuse_public_key,
        secret_key=s.langfuse_secret_key,
        host=s.langfuse_host or None,
        mask=mask_value,
    )
