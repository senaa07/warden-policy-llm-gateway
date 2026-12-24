"""Per-step Langfuse spans under the run's trace ("warden run · <agent>"): `plan`,
`tool · <tool> → <outcome>`, `approval wait`, `extract · <source tools>`, `answer`, `my access`.

A span carries ids, names and the firewall's words only (decision, codes, risk tier, approval ids,
counts, model alias). Never an argument, a value's content or a model text: only the keys in
`ALLOWED` pass, each as a short string of a closed charset. The input/output panes hold a
content-free summary built the same way (`safe`). Masking of the client still applies on top
(warden_common.tracing).

When Warden stops or pauses something the span says so with Langfuse's own fields: level ERROR
(deny, failure), WARNING (approval, redaction) and a short status message built from the code and
the firewall's fixed safe message.
"""

import re
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from typing import Any

from warden_common.codes import REASONS
from warden_common.tracing import observation

ALLOWED = frozenset(
    {
        "tool", "risk_tier", "decision", "code", "codes", "stage", "approval_id", "decided_by",
        "revision", "parents", "step", "planner", "planner_model", "route", "tokens_in",
        "tokens_out", "latency_ms", "rag_hits", "redactions", "policy", "policy_version",
        "source_tools", "n_args", "outcome",
    }
)  # fmt: skip
MAX_LEN = 80
_LABEL_BAD = re.compile(r"[^A-Za-z0-9_.$-]")
_VALUE_BAD = re.compile(r"[^A-Za-z0-9_.:/,+=·→$ -]")
_KEY_BAD = re.compile(r"[^A-Za-z0-9_.-]")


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


def _val(v: Any) -> str:
    if isinstance(v, list | tuple | set | frozenset):
        v = ",".join(str(i) for i in (sorted(v, key=str) if isinstance(v, set | frozenset) else v))
    return _VALUE_BAD.sub("", str(v))[:MAX_LEN]


def _clean(attrs: dict[str, Any]) -> dict[str, str]:
    return {k: _val(v) for k, v in attrs.items() if k in ALLOWED and v is not None}


def safe(v: Any, depth: int = 0) -> Any:
    """A content-free summary for an input/output pane: bool, number, short charset-bounded text,
    and lists/dicts of those (at most 3 levels, 20 entries, keys of a closed charset)."""
    if isinstance(v, bool) or v is None or isinstance(v, int | float):
        return v
    if isinstance(v, dict) and depth < 3:
        return {_KEY_BAD.sub("", str(k))[:40]: safe(x, depth + 1) for k, x in list(v.items())[:20]}
    if isinstance(v, list | tuple | set | frozenset) and depth < 3:
        return [safe(x, depth + 1) for x in list(v)[:20]]
    return _val(v)


def flag_message(*parts: Any) -> str:
    """`CODE: the fixed safe message`, short and plain: a status message for Langfuse."""
    return ": ".join(p for p in (_VALUE_BAD.sub("", str(x)) for x in parts if x) if p)[:200]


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

    def flag(self, level: str, message: str) -> None:
        """Mark the span WARNING (approval, redaction) or ERROR (deny, failure) with a short
        status message (code and fixed safe message, never an exception text)."""
        with suppress(Exception):
            self._inner.update(level=level, status_message=flag_message(message))

    def io(self, input: Any = None, output: Any = None) -> None:
        """Fill the input/output panes with a content-free summary."""
        with suppress(Exception):
            kw: dict[str, Any] = {}
            if input is not None:
                kw["input"] = safe(input)
            if output is not None:
                kw["output"] = safe(output)
            self._inner.update(**kw)


@contextmanager
def span(name: str, **attrs: Any) -> Iterator[Span]:
    with observation(name, metadata=_clean(attrs)) as inner:
        yield Span(inner)


# --- the run trace's outcome ------------------------------------------------------------------

# A run Warden stopped on purpose (policy, approval, kill switch, budget, no plan, withheld output)
# is `blocked`; anything else that ended a run badly is `failed`.
BLOCKED_CODES = frozenset(
    {
        "APPROVAL_REJECTED", "APPROVAL_TIMEOUT", "NO_SKILL_MATCH", "BUDGET_EXCEEDED",
        "CONFIDENTIAL_TO_CLOUD", "LLM_CONFIDENTIALITY_EXCEEDED", "OUTPUT_SHAPE_MISMATCH",
        "RUN_HALTED", "RUN_ENDED", "BUNDLE_CHANGED", "CAPABILITY_REVOKED",
        "CAPABILITY_REVOKED_UNKNOWN", "TOOL_DEFINITION_CHANGED", "AGENT_SUSPENDED", "KILL_SWITCH",
        "PLAN_INVALID", "STEP_LIMIT", "INSUFFICIENT_FUNDS", "AMOUNT_INVALID",
        "CURRENCY_NOT_SUPPORTED", "CONFIRM_DECLINED", "CONFIRM_TIMEOUT",
    }
)  # fmt: skip
# A tool, sandbox, search or infrastructure failure is `failed` even when the firewall's answer
# carried a code and a safe message: no policy stopped it.
FAILED_CODES = frozenset(
    {
        "EXECUTION_FAILED", "TOOL_ERROR", "SANDBOX_UNAVAILABLE", "SANDBOX_TIMEOUT",
        "EXECUTION_INTERRUPTED", "EXTERNAL_RESULT_TIMEOUT", "CALL_NOT_EXECUTABLE",
        "REGISTRY_UNAVAILABLE", "AUDIT_UNAVAILABLE", "PDP_UNAVAILABLE", "VALUE_UNAVAILABLE",
        "RAG_UNAVAILABLE", "EMBEDDER_UNAVAILABLE", "INTERNAL_ERROR", "RUN_TIMEOUT",
        "RUN_CANCELLED", "PLANNER_FAILED", "EXTRACTION_FAILED", "NUMBER_NOT_IN_SOURCE",
        "OUTCOME_UNKNOWN", "INVALID_ARGUMENT", "IDEMPOTENCY_CONFLICT", "TOOL_CREDENTIAL_MISSING",
        "TOOL_CREDENTIAL_INVALID",
    }
)  # fmt: skip
OUTCOMES = ("allowed", "approval", "blocked", "failed")


def outcome_of(status: str, code: str, blocked: list[Any], redacted: bool = False) -> str:
    """`policy_outcome`: allowed | approval | blocked | failed (a redaction is still `allowed`,
    with its own tag)."""
    del redacted
    if status == "waiting_approval":
        return "approval"
    if status == "completed":
        return "allowed"
    broken = REASONS.get(code, 0) >= 500 and code not in BLOCKED_CODES
    if code in FAILED_CODES or broken:
        return "failed"
    if blocked or status == "halted" or code in BLOCKED_CODES:
        return "blocked"
    return "failed"


def code_of_reason(reason: str) -> str:
    """`CODE:detail` -> `CODE` (the detail can carry an argument name or tag)."""
    return reason.split(":", 1)[0]


def run_tags(
    outcome: str, status: str, code: str, effects: list[tuple[str, list[str]]]
) -> list[str]:
    """Trace tags for a finished run segment: `blocked`, `approval-required`, `redacted`,
    `approval-rejected`, `no-plan`, `failed` and `code:<CODE>`, from the run's own audit rows
    (effect, reasons) and its end code. Labels only."""
    # a paused run is not tagged: tags only accumulate, and `approval-required` says it already
    tags = [] if status == "waiting_approval" else [f"status:{status}"]
    codes: list[str] = []
    for effect, reasons in effects:
        if effect in ("deny", "require_approval"):
            codes += [code_of_reason(r) for r in reasons]
        if effect == "require_approval":
            tags.append("approval-required")
        if effect == "allow_redacted":
            tags.append("redacted")
    if outcome == "approval":
        tags.append("approval-required")
    if outcome in ("blocked", "failed"):
        tags.append(outcome)
        codes.append(code)
    if code == "APPROVAL_REJECTED":
        tags.append("approval-rejected")
    if code == "NO_SKILL_MATCH":
        tags.append("no-plan")
    codes = [c for c in dict.fromkeys(codes) if re.fullmatch(r"[A-Z][A-Z0-9_]{1,63}", c)]
    tags += [f"code:{c}" for c in codes[:10]]
    return list(dict.fromkeys(tags))
