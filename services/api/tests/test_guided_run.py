"""Guided actions through the whole run graph: topic, missing values, refusals, confirmation, wording."""

import json
import re
from typing import Any, cast

import pytest
from test_graph import FakeContent, FakeExtractor, allowed, answer, blocked, inputs, make
from warden_api.catalog import catalog_from_rows
from warden_api.executor import EMPTY_LIST_TEXT, action_of
from warden_api.extractor import ExtractionFailed
from warden_api.firewall_client import ToolCallResult
from warden_api.graph import abort_run, resume_graph, run_graph
from warden_api.results import Result, fixed_text
from warden_api.skills import Selection, Skill
from warden_api.topic import OFF_TOPIC_TEXT, Topic

PAY, BALANCE, RAG = "banking.schedule_transfer", "banking.account_balance", "rag.search"
OBJ = {"type": "object"}
MAIL, SLACK = "mail.send_email", "slack.post_message"
CATALOG = catalog_from_rows(
    [
        {"tool_name": t, "description": t, "input_schema": OBJ, "risk": "low"}
        for t in (PAY, BALANCE, RAG, MAIL, SLACK)
    ]
)
BANK = Skill("mail", "bank", (PAY, BALANCE, RAG, MAIL, SLACK), ("pay",), "GUIDE")
RECEIPT = json.dumps(
    {
        "status": "sent",
        "reference": "tr-1",
        "amount": "50.00",
        "currency": "EUR",
        "balance_after": "9.00",
    }
)
REFUSED = {"kind": "not_available"}
SENT = "Done: 50.00 EUR was sent. Reference tr-1."


def call(tool: str, out: str, sid: str = "s1") -> dict[str, Any]:
    return {"id": sid, "op": "call", "tool": tool, "args": {}, "out": out}


PAY_PLAN = {"steps": [call(PAY, "t"), answer({"ref": "$t"})]}


def bank(plans: Any, results: Any, data: Any = None, topic: Topic | None = None) -> Any:
    g, deps, fw, pool, planner, _ = make(plans, results, data, FakeExtractor())
    seen: list[Any] = []

    async def load() -> Any:
        return CATALOG

    async def select(q: str, cap: Any, ok: Any, areas: Any = ()) -> Selection:
        seen.append(tuple(areas))
        return Selection((BANK,), BANK.tools, "trigger")

    async def check(q: str, run_id: str) -> Topic:
        return topic or Topic("on", ("banking",))

    async def tell(result: Result, q: str, run_id: str) -> str:
        return fixed_text(result, {})

    deps.load_catalog, deps.select_fn, deps.topic_fn, deps.tell_fn = load, select, check, tell
    return g, deps, fw, pool, planner, seen


def ask(query: str = "do it") -> Any:
    return {**inputs(), "query": query, "capability_tools": list(BANK.tools), "source": "web"}


def stored(pool: Any) -> dict[str, Any]:
    result: dict[str, Any] = json.loads(pool.final()[3])
    return result


async def test_runs_that_end_without_a_call() -> None:
    # off topic: a fixed text, the planner is never asked
    g, deps, fw, pool, planner, _ = bank([], [], topic=Topic("off", ()))
    out = await run_graph(g, deps, ask())
    assert (out["status"], out["answer"]) == ("completed", OFF_TOPIC_TEXT) and planner.seen == []
    assert stored(pool)["code"] == "OFF_TOPIC" and fw.calls == [] and fw.ended == 1

    # missing values: the fixed questions, nothing is called
    miss = [{"tool": PAY, "arg": "amount", "question": "How much should I transfer?"}]
    g, deps, fw, pool, _, seen = bank([{"kind": "needs_detail", "missing": miss}], [])
    out = await run_graph(g, deps, ask())
    assert "How much should I transfer?" in out["answer"] and out["status"] == "completed"
    assert stored(pool)["missing"] == [{"tool": PAY, "arg": "amount"}]
    assert fw.calls == [] and seen == [("banking",)]  # the topic's areas reach the skill selection

    # a refusal is asked again once; it stands only when the documents cannot help
    g, deps, fw, pool, planner, _ = bank([REFUSED, REFUSED], [])
    out = await run_graph(g, deps, ask())
    assert stored(pool)["code"] == "NOT_AVAILABLE" and fw.calls == [] and out["answer"]
    assert [p["feedback"] for p in planner.seen] == [[], [{"code": "NO_CALL", "path": "/steps"}]]

    # ... otherwise code searches the documents
    g, deps, fw, pool, _, _ = bank([REFUSED, REFUSED], [], topic=Topic("on", ("rag",)))
    await run_graph(g, deps, ask())
    assert pool.plans()[-1][5] is True and RAG in pool.plans()[-1][3]


@pytest.mark.parametrize(
    ("kind", "decision", "code"),
    [
        ("user_confirm", "rejected", "CONFIRM_DECLINED"),
        ("user_confirm", "expired", "CONFIRM_TIMEOUT"),
        ("approver", "rejected", "APPROVAL_REJECTED"),
        ("approver", "expired", "APPROVAL_TIMEOUT"),
    ],
)
async def test_nothing_is_sent_without_a_yes(kind: str, decision: Any, code: str) -> None:
    g, deps, fw, pool, _, _ = bank(
        [PAY_PLAN], [ToolCallResult("pending_approval", approval_id="ap1", kind=kind)]
    )
    told: list[str] = []

    async def notify(approval_id: str, *_: str) -> None:
        told.append(approval_id)

    class Events:
        async def emit(self, *a: Any, **k: Any) -> int:
            return 1

    deps.notify, deps.events = notify, Events()
    out = await run_graph(g, deps, ask())
    assert out["status"] == "waiting_approval" and out["answer"] == ""
    assert told == ([] if kind == "user_confirm" else ["ap1"])  # no notice before the user said yes
    out = await resume_graph(g, deps, "run_1", "ap1", decision)
    assert (
        out["error_code"] == code and len(fw.calls) == 1 and stored(pool)["outcome"] == "declined"
    )
    assert "nothing was done" in out["answer"]


async def test_confirmation_then_approver_then_receipt() -> None:
    waits = [
        ToolCallResult("pending_approval", approval_id=i, kind=k)
        for i, k in (("ap1", "user_confirm"), ("ap2", "approver"))
    ]
    g, deps, fw, pool, _, _ = bank([PAY_PLAN], [*waits, allowed("v_r")], {"v_r": RECEIPT})
    await run_graph(g, deps, ask())
    out = await resume_graph(g, deps, "run_1", "ap1", "approved")
    assert out["status"] == "waiting_approval" and out["approval_id"] == "ap2"
    out = await resume_graph(g, deps, "run_1", "ap2", "approved")
    assert out["status"] == "completed"
    assert out["answer"] == SENT.replace("sent.", "sent, after an approver approved it.", 1)
    assert [c["approval_id"] for c in fw.calls] == [None, "ap1", "ap2"]
    assert stored(pool) == {
        "outcome": "done",
        "code": "OK",
        "result_code": 200,
        "missing": [],
        "sources": [],
    }


async def test_money_that_moved_is_named_even_when_a_later_step_fails() -> None:
    plan = {"steps": [call(PAY, "t"), call(RAG, "x", "s2"), answer({"ref": "$x"})]}
    g, deps, *_ = bank([plan], [allowed("v_r"), blocked()], {"v_r": RECEIPT})
    out = await run_graph(g, deps, ask())
    assert out["status"] == "failed" and out["answer"].startswith(SENT)

    # the balance is a sentence, not raw data
    plan = {"steps": [call(BALANCE, "b"), answer({"ref": "$b"})]}
    data = {"v_b": json.dumps({"account": "Acme", "currency": "EUR", "balance": "1000000.00"})}
    g, deps, *_ = bank([plan], [allowed("v_b")], data)
    out = await run_graph(g, deps, ask())
    assert out["answer"] == "The company account holds 1000000.00 EUR."

    # a tool that returned nothing is "not found", not a finished request
    for text in ("Nothing found.", "Not found in the documents you can read."):
        g, deps, _, pool, _, _ = bank([plan], [allowed("v_b")], {"v_b": text})
        out = await run_graph(g, deps, ask())
        assert out["status"] == "completed" and stored(pool)["code"] == "NOT_FOUND"

    # an empty inbox or list is an answer, in words; an empty search next to "not found" is not
    g, deps, _, pool, _, _ = bank([plan], [allowed("v_b")], {"v_b": "[]"})
    out = await run_graph(g, deps, ask())
    assert out["answer"] == EMPTY_LIST_TEXT and stored(pool)["code"] == "OK"
    steps = [call(BALANCE, "a"), call(BALANCE, "b", "s2"), answer({"ref": "$a"}, {"ref": "$b"})]
    found = {"v_a": "Not found in the documents you can read.", "v_b": "[]"}
    g, deps, _, pool, _, _ = bank([{"steps": steps}], [allowed("v_a"), allowed("v_b")], found)
    await run_graph(g, deps, ask())
    assert stored(pool)["code"] == "NOT_FOUND"


async def test_a_payment_that_was_never_planned_is_not_done() -> None:
    skipped = {"kind": "no_payment"}
    g, deps, fw, pool, planner, _ = bank([skipped, skipped], [], topic=Topic("on", ("rag",)))
    out = await run_graph(g, deps, ask())
    assert stored(pool)["code"] == "NOT_AVAILABLE" and fw.calls == [] and out["answer"]
    assert planner.seen[1]["feedback"] == [{"code": "NO_PAYMENT", "path": "/steps"}]


def act(tool: str, out: str, sid: str, **args: str) -> dict[str, Any]:
    return {**call(tool, out, sid), "args": {k: {"literal": v} for k, v in args.items()}}


SEND = act(MAIL, "m", "s1", to="a@acme.test", subject="Hi", body="SECRET BODY")
POST = act(SLACK, "p", "s2", channel="general", text="SECRET TEXT")
MAILED = 'Your email to a@acme.test with the subject "Hi" was sent. Reference sent-1.'
POSTED = "Your message in #general was posted. Reference msg-1."
ACTED = {"v_m": '{"id": "sent-1", "status": "sent"}', "v_p": '{"id": "msg-1", "status": "posted"}'}


async def test_actions_are_named_with_their_status() -> None:
    # one mail: the sentence replaces the raw result; it carries the result's labels
    g, deps, *_ = bank([{"steps": [SEND, answer({"ref": "$m"})]}], [allowed("v_m")], ACTED)
    out = await run_graph(g, deps, ask())
    assert out["answer"] == MAILED and len(out["parts"]) == 1

    # after an approver
    wait = ToolCallResult("pending_approval", approval_id="ap1", kind="approver")
    g, deps, *_ = bank([{"steps": [SEND, answer({"ref": "$m"})]}], [wait, allowed("v_m")], ACTED)
    await run_graph(g, deps, ask())
    out = await resume_graph(g, deps, "run_1", "ap1", "approved")
    assert "was sent, after an approver approved it. Reference sent-1." in out["answer"]

    # two actions, and what else the answer holds stays
    steps = [SEND, POST, call(BALANCE, "x", "s3"), answer({"ref": "$m"}, {"ref": "$x"})]
    data = {**ACTED, "v_x": "forty two"}
    g, deps, *_ = bank([{"steps": steps}], [allowed(v) for v in ("v_m", "v_p", "v_x")], data)
    out = await run_graph(g, deps, ask())
    assert out["answer"] == f"{MAILED}\n{POSTED}forty two"

    # an action ran, the next one was stopped: the first is named first
    plan = {"steps": [SEND, POST, answer({"ref": "$p"})]}
    g, deps, *_ = bank([plan], [allowed("v_m"), blocked()], ACTED)
    out = await run_graph(g, deps, ask())
    assert out["status"] == "failed" and out["answer"].startswith(MAILED + "\n")

    # a result that does not show it: never "sent"
    g, deps, *_ = bank([{"steps": [SEND, answer({"ref": "$m"})]}], [allowed("v_m")], {"v_m": "ok"})
    out = await run_graph(g, deps, ask())
    assert "does not say that it was sent" in out["answer"]


@pytest.mark.parametrize("cause", ["NUMBER_NOT_IN_SOURCE", "GATEWAY_ERROR"])
async def test_an_action_ran_and_the_answer_failed(cause: str) -> None:
    """The run's reason speaks of its last step only: the mail is still named as sent."""

    class Broken:
        async def extract(self, *_a: Any, **_k: Any) -> str:
            raise ExtractionFailed("x", cause)

    schema = {"type": "object", "properties": {"n": {"type": "number"}}}
    read = {"id": "e", "op": "extract", "from": ["$m"], "schema": schema, "instruction": "x"}
    plan = {"steps": [SEND, {**read, "out": "x"}, answer({"ref": "$x"})]}
    g, deps, *_ = bank([plan], [allowed("v_m")], ACTED)
    deps.extractor = cast(Any, Broken())
    out = await run_graph(g, deps, ask())
    assert out["error_code"] == cause and out["answer"].startswith(MAILED + "\n")
    assert not re.search(r"(?i)nothing was|please try again", out["answer"])


async def test_a_transfer_that_may_have_run_ends_unknown() -> None:
    plan = {"steps": [call(PAY, "t"), answer({"ref": "$t"})]}
    for code, outcome, number in [
        ("TOOL_REPLY_LOST", "unknown", 504),
        ("NEW_REASON", "unknown", 520),
        ("RESULT_NOT_SAVED", "ran", 507),
        ("BANK_UNAVAILABLE", "failed", 503),
    ]:
        g, deps, _, pool, _, _ = bank([plan], [ToolCallResult("failed", code=code)])
        out = await run_graph(g, deps, ask())
        got = stored(pool)
        assert out["error_code"] == code
        assert (got["outcome"], got["code"], got["result_code"]) == (outcome, code, number)


async def test_an_argument_the_user_may_not_read_is_left_out() -> None:
    content = FakeContent({**ACTED, "v_to": "boss@acme.test", "v_sub": "[urgent] hi"})
    content.denied = {"v_to"}
    entry = {
        "tool": MAIL,
        "ref": "v_m",
        "args": {"to": {"ref": "v_to"}, "subject": {"ref": "v_sub"}},
        "approved": False,
    }
    facts, used = await action_of(content, "run_1", entry)
    assert "recipient" not in facts and facts["subject"] == "[urgent] hi" and used == ["v_sub"]
    assert set(content.purposes) == {"answer"}


async def test_a_run_ended_from_outside_never_forgets_an_action_that_may_have_run() -> None:
    _, deps, _, pool, _, _ = bank([], [])
    for acted, want in [
        ([MAIL], "TOOL_OUTCOME_UNKNOWN"),
        ([SLACK, PAY], "OUTCOME_UNKNOWN"),  # the transfer first
        ([], "STEP_FAILED"),
    ]:
        pool.acted = acted
        assert (await abort_run(deps, "run_1", "STEP_FAILED"))["error_code"] == want

    class Down:
        async def fetchval(self, *_a: Any) -> Any:
            raise RuntimeError("pool exhausted")

    deps.pool = Down()
    out = await abort_run(deps, "run_1", "STEP_FAILED")
    assert out["error_code"] == "TOOL_OUTCOME_UNKNOWN"


@pytest.mark.parametrize(
    ("acted", "want"),
    [
        ([PAY], "INTERNAL_ERROR"),  # the receipt accounts for the only transfer
        ([PAY, PAY], "OUTCOME_UNKNOWN"),  # a second one was under way
        ([PAY, MAIL], "TOOL_OUTCOME_UNKNOWN"),
    ],
)
async def test_an_internal_error_compares_the_calls_with_the_receipts(
    acted: list[str], want: str
) -> None:
    plan = {"steps": [call(PAY, "t"), call(BALANCE, "x", "s2"), answer({"ref": "$x"})]}
    g, deps, _, pool, _, _ = bank([plan], [allowed("v_r")], {"v_r": RECEIPT})
    pool.acted = acted  # the second step has no result left: it fails unexpectedly
    out = await run_graph(g, deps, ask())
    assert out["error_code"] == want and out["answer"].startswith(SENT)
    assert "Please try again" not in out["answer"]


async def test_a_run_halted_meanwhile_stores_no_done_result() -> None:
    plan = {"steps": [call(BALANCE, "b"), answer({"ref": "$b"})]}
    g, deps, _, pool, _, _ = bank([plan], [allowed("v_b")], {"v_b": "1"})
    pool.status["run_1"] = "halted"  # the firewall halted it while the steps went on
    out = await run_graph(g, deps, ask())
    assert (out["status"], out["error_code"]) == ("halted", "RUN_HALTED")
