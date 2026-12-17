"""Per-step Langfuse spans under the run's `warden-run` trace: `plan`, `tool:<name>`,
`approval-wait`, `extract`.

A span carries ids, names and the firewall's words only (decision, code, risk tier, approval id,
counts). Never an argument, a value's content or a model text: only the keys in `ALLOWED` pass,
each as a short string. Masking of the client still applies on top (warden_common.tracing).
"""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from warden_common.tracing import get_langfuse

ALLOWED = frozenset({"decision", "code", "risk_tier", "approval_id", "revision", "parents"})
MAX_LEN = 80


def _clean(attrs: dict[str, Any]) -> dict[str, str]:
    return {k: str(v)[:MAX_LEN] for k, v in attrs.items() if k in ALLOWED and v is not None}


class Span:
    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def set(self, **attrs: Any) -> None:
        """Add attributes known only after the step ran."""
        self._inner.update(metadata=_clean(attrs))


@contextmanager
def span(name: str, **attrs: Any) -> Iterator[Span]:
    with get_langfuse().start_as_current_observation(name=name, metadata=_clean(attrs)) as inner:
        yield Span(inner)
