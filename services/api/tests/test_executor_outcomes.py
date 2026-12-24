"""What a failed or interrupted tool call means for the run (guided actions)."""

from typing import Any, cast

import pytest
from warden_api.executor import TRANSFER_TOOL, Executor, RunStop, StepRetry, receipt_of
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


async def ended(fw: Any, tool: str) -> RunStop:
    content = Content("BANK_UNAVAILABLE: the tool's text is never read")
    with pytest.raises(RunStop) as e:
        await executor(content, fw, tool)._call(step(tool), [], {}, dict(STATE), None)
    assert content.reads == []
    return e.value


async def test_a_call_ends_with_the_exact_reason() -> None:
    sent = WardenError("FIREWALL_REPLY_LOST", "timeout", 503)
    never = WardenError("FIREWALL_UNAVAILABLE", "down", 503)
    broken = WardenError("FIREWALL_ERROR", "not json", 502)
    for tool in (TRANSFER_TOOL, "mail.send_email"):
        for fw, want in [
            # the firewall's own reason, unchanged; also one this api does not know
            (Fw(ToolCallResult("failed", code="INSUFFICIENT_FUNDS")), "INSUFFICIENT_FUNDS"),
            (Fw(ToolCallResult("failed", code="SANDBOX_TIMEOUT")), "SANDBOX_TIMEOUT"),
            (Fw(ToolCallResult("failed", code="NEW_REASON")), "NEW_REASON"),
            (Fw(ToolCallResult("blocked", code="GROUP_REQUIRED")), "GROUP_REQUIRED"),
            # stored "failed": it never reached the tool
            (Fw(sent, CallOutcome("failed", code="GROUP_REQUIRED")), "GROUP_REQUIRED"),
            # a lost reply never becomes "did not run"
            (Fw(sent, CallOutcome("unknown")), "FIREWALL_REPLY_LOST"),
            (Fw(sent, CallOutcome("unknown", code="TOOL_REPLY_LOST")), "TOOL_REPLY_LOST"),
            (Fw(sent, CallOutcome("unknown", code="INTERNAL")), "FIREWALL_REPLY_LOST"),
            (Fw(never, CallOutcome("unknown")), "TOOL_OUTCOME_UNKNOWN"),
            (Fw(sent, CallOutcome("none")), "FIREWALL_REPLY_LOST"),  # the second send is lost too
            (Fw(broken, CallOutcome("none")), "FIREWALL_ERROR"),
        ]:
            assert (await ended(fw, tool)).code == want, want
        # the firewall was never reached, twice: certain that nothing ran
        with pytest.raises(WardenError) as e:
            await executor(Content(""), Fw(never, CallOutcome("none")), tool)._call(
                step(tool), [], {}, dict(STATE), None
            )
        assert e.value.code == "FIREWALL_UNAVAILABLE"
        with pytest.raises(StepRetry) as r:  # the record cannot be read either
            await executor(Content(""), Fw(sent, never), tool)._call(
                step(tool), [], {}, dict(STATE), None
            )
        assert r.value.code == "FIREWALL_REPLY_LOST"
        # the first send arrives after the record was read: "already used" would deny it
        late = Fw(sent, CallOutcome("none"))
        answers: Any = iter([sent, ToolCallResult("blocked", code="STEP_ALREADY_USED")])

        async def toolcall(*a: Any, **k: Any) -> ToolCallResult:
            late.result = next(answers)  # noqa: B023
            return await Fw.toolcall(late)  # noqa: B023

        late.toolcall = toolcall  # type: ignore[method-assign]
        assert (await ended(late, tool)).code == "FIREWALL_REPLY_LOST"


async def test_the_receipt_id_is_kept() -> None:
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


async def test_a_user_without_an_account_gets_an_honest_not_found() -> None:
    tool = "banking.list_transactions"
    fw = Fw(ToolCallResult("failed", code="NOT_FOUND", output_value_id="v_e"))
    out = await executor(Content(""), fw, tool)._call(
        step(tool), [{"t": "step"}], {}, dict(STATE), None
    )
    assert out.update["todo"] == []  # no later step runs
    assert out.update["answer"] == [{"literal": NOT_FOUND, "from_retrieved_content": False}]


async def test_an_external_action_whose_result_is_not_posted_did_run() -> None:
    class Down(Fw):
        async def post_result(self, *a: Any) -> Any:
            raise WardenError("FIREWALL_UNAVAILABLE", "down", 503)

    class Runner:
        def handles(self, tool: str) -> bool:
            return True

        async def run(self, tool: str, args: dict[str, Any]) -> tuple[str, bool]:
            return "sent", False

    ex = executor(
        Content(""), Down(ToolCallResult("allowed", tool_call_id="tc")), "mail.send_email"
    )
    ex._external = Runner()
    with pytest.raises(RunStop) as e:
        await ex._call(step("mail.send_email"), [], {}, dict(STATE), None)
    assert e.value.code == "RESULT_NOT_SAVED"
