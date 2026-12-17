"""Per-step Langfuse spans under the run's trace ("warden run · <agent>"): `plan`,
`tool · <tool> → <outcome>`, `approval wait`, `extract · <source>`, `answer`, `my access`.

A span carries ids, names and the firewall's words only (decision, code, risk tier, approval id,
counts). Never an argument, a value's content or a model text: only the keys in `ALLOWED` pass,
each as a short string. Masking of the client still applies on top (warden_common.tracing).
"""

import re
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from typing import Any

from warden_common.tracing import observation

ALLOWED = frozenset({"decision", "code", "risk_tier", "approval_id", "revision", "parents"})
MAX_LEN = 80
_LABEL_BAD = re.compile(r"[^A-Za-z0-9_.$-]")


def label(text: Any) -> str:
    """A plan-chosen identifier (tool or reference name) made safe for a span name."""
    return _LABEL_BAD.sub("", str(text))[:40]


def tool_outcome(status: str, code: str | None) -> str:
    """The firewall's verdict as a short phrase for a span name."""
    if status == "allowed":
        return "allowed"
    if status == "pending_approval":
        return "waiting approval"
    word = "failed" if status == "failed" else "denied"
    return f"{word} {label(code)}".strip()


def _clean(attrs: dict[str, Any]) -> dict[str, str]:
    return {k: str(v)[:MAX_LEN] for k, v in attrs.items() if k in ALLOWED and v is not None}


class Span:
    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def set(self, **attrs: Any) -> None:
        """Add attributes known only after the step ran."""
        with suppress(Exception):  # tracing never fails a run
            self._inner.update(metadata=_clean(attrs))

    def rename(self, name: str) -> None:
        """Name known only after the step ran (a tool call's outcome)."""
        with suppress(Exception):
            self._inner.update(name=name[:120])


@contextmanager
def span(name: str, **attrs: Any) -> Iterator[Span]:
    with observation(name, metadata=_clean(attrs)) as inner:
        yield Span(inner)
