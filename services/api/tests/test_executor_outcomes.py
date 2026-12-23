"""What a failed or interrupted tool call means for the run (guided actions)."""

from typing import Any, cast

import pytest
from warden_api.executor import TRANSFER_TOOL, Executor, RunStop, receipt_of
from warden_api.extractor import NOT_FOUND
from warden_api.firewall_client import CallOutcome, ToolCallResult
from warden_common.errors import WardenError


class Content:
    def __init__(self, text: str | None) -> None:
        self.text = text
        self.reads: list[tuple[str, str]] = []

    async def read(self, vid: str, purpose: str, run_id: str, **k: Any) -> str:
        self.reads.append((purpose, run_id))
        if self.text is None:
            raise WardenError("BAD_REQUEST", "x", 400)
        return self.text


def executor(content: Content, fw: Any = None, tool: str = TRANSFER_TOOL) -> Executor:
    none = cast(Any, None)
    spec = type("T", (), {"input_schema": {"type": "object"}, "risk": "high"})()
    catalog = cast(Any, {tool: spec})
    return Executor(fw or none, cast(Any, content), none, catalog, lambda _r: "c", "run_1")


def tool_says(text: str) -> str:
    return f"Error executing tool schedule_transfer: {text}"


async def test_a_transfer_is_only_not_sent_when_that_is_certain() -> None:
    unknown = "OUTCOME_UNKNOWN"
    for code, text, want in [
        ("TOOL_ERROR", "INSUFFICIENT_FUNDS: too little (HTTP 409)", "INSUFFICIENT_FUNDS"),
        ("TOOL_ERROR", "AMOUNT_INVALID: no (HTTP 422)", "AMOUNT_INVALID"),
        ("TOOL_ERROR", "CURRENCY_NOT_SUPPORTED: EUR only", "CURRENCY_NOT_SUPPORTED"),
        ("TOOL_ERROR", "IDEMPOTENCY_CONFLICT: other args", "TOOL_ERROR"),
        ("TOOL_ERROR", "BANK_UNAVAILABLE: database down", "TOOL_ERROR"),
        ("TOOL_ERROR", "TOOL_CREDENTIAL_INVALID: scope", "TOOL_ERROR"),
        ("TOOL_ERROR", "BACKEND_UNAVAILABLE: ReadTimeout", unknown),
        ("TOOL_ERROR", "BACKEND_ERROR: Internal Server Error (HTTP 500)", unknown),
        ("TOOL_ERROR", "failed, not INSUFFICIENT_FUNDS: x", unknown),  # only at the start
        ("TOOL_ERROR", "INSUFFICIENT_FUNDSX: x", unknown),
        ("TOOL_ERROR", None, unknown),  # the message cannot be read
        ("EXECUTION_FAILED", "", unknown),
        ("SANDBOX_TIMEOUT", "", unknown),
        ("EXECUTION_INTERRUPTED", "", unknown),
        ("EXTERNAL_RESULT_TIMEOUT", "", unknown),
        ("OUTPUT_SHAPE_MISMATCH", "", unknown),
        ("SANDBOX_UNAVAILABLE", "", "SANDBOX_UNAVAILABLE"),
    ]:
        content = Content(None if text is None else tool_says(text))
        got = await executor(content)._failure(TRANSFER_TOOL, code, "v_e")
        assert got == want, (code, text)
    # other tools keep the firewall's code, whatever their text says
    other = executor(Content("INSUFFICIENT_FUNDS: x"))
    assert await other._failure("mail.send_email", "TOOL_ERROR", "v") == "TOOL_ERROR"


class Fw:
    """A firewall that answers one tool call, or loses it."""

    def __init__(self, result: ToolCallResult | WardenError, outcome: Any = None) -> None:
        self.result, self.outcome = result, outcome

    async def toolcall(self, *a: Any, **k: Any) -> ToolCallResult:
        if isinstance(self.result, WardenError):
            raise self.result
        return self.result

    async def call_outcome(self, run_id: str, step: int) -> Any:
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


STATE = {"run_id": "run_1", "step_no": 1, "executed": 0, "user_id": "u"}


def step(tool: str) -> dict[str, Any]:
    return {"op": "call", "tool": tool, "args": {}, "out": "r"}


async def test_the_call_step_ends_with_the_right_code_and_keeps_the_receipt_id() -> None:
    lost = WardenError("FIREWALL_UNAVAILABLE", "timeout", 503)
    for fw, want in [
        (Fw(lost, CallOutcome("unknown", changes=True)), "OUTCOME_UNKNOWN"),
        # stored "failed": it never reached the tool, so the firewall's own code stands
        (Fw(lost, CallOutcome("failed", code="GROUP_REQUIRED")), "GROUP_REQUIRED"),
        (Fw(lost, CallOutcome("failed", code="EXECUTION_FAILED")), "EXECUTION_FAILED"),
        (Fw(lost, CallOutcome("none")), "OUTCOME_UNKNOWN"),  # the second send is lost too
        (Fw(ToolCallResult("failed", code="SANDBOX_TIMEOUT")), "OUTCOME_UNKNOWN"),
        (Fw(ToolCallResult("blocked", code="GROUP_REQUIRED")), "GROUP_REQUIRED"),
    ]:
        ex = executor(Content(""), fw)
        with pytest.raises(RunStop) as e:
            await ex._call(step(TRANSFER_TOOL), [], {}, dict(STATE), None)
        assert e.value.code == want, want

    ok = Fw(ToolCallResult("allowed", output_value_id="v_receipt"))
    out = await executor(Content(""), ok)._call(step(TRANSFER_TOOL), [], {}, dict(STATE), None)
    assert out.update["receipts"] == [
        {"tool": TRANSFER_TOOL, "ref": "v_receipt", "args": {}, "approved": False}
    ]
    content = Content('{"status": "sent", "amount": "50.00", "extra": "x", "memo": 1}')
    got = await receipt_of(cast(Any, content), "run_1", "v_receipt")
    assert got == {"status": "sent", "amount": "50.00", "memo": 1}
    assert content.reads == [("answer", "run_1")]  # reader-checked for the run's own user
    assert await receipt_of(cast(Any, Content("[1]")), "run_1", "v") == {}


async def test_a_lost_answer_of_an_acting_tool_never_says_try_again() -> None:
    lost = WardenError("FIREWALL_UNAVAILABLE", "timeout", 503)
    ex = executor(Content(""), Fw(lost, CallOutcome("none")), "mail.send_email")
    with pytest.raises(RunStop) as e:
        await ex._call(step("mail.send_email"), [], {}, dict(STATE), None)
    assert e.value.code == "TOOL_OUTCOME_UNKNOWN"


async def test_a_user_without_an_account_gets_an_honest_not_found() -> None:
    tool = "banking.list_transactions"
    fw = Fw(ToolCallResult("failed", code="TOOL_ERROR", output_value_id="v_e"))
    text = "Error executing tool list_transactions: NOT_FOUND: account not found (HTTP 404)"
    out = await executor(Content(text), fw, tool)._call(
        step(tool), [{"t": "step"}], {}, dict(STATE), None
    )
    assert out.update["todo"] == []  # no later step runs
    assert out.update["answer"] == [{"literal": NOT_FOUND, "from_retrieved_content": False}]
    with pytest.raises(RunStop) as e:
        await executor(Content("boom"), fw, tool)._call(step(tool), [], {}, dict(STATE), None)
    assert e.value.code == "TOOL_ERROR"
