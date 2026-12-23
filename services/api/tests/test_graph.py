import asyncio
import json
from collections.abc import Sequence
from types import SimpleNamespace
from typing import Any, cast
from urllib.parse import quote

import pytest
from langgraph.checkpoint.memory import InMemorySaver
from warden_api.capability_store import MemoryCapabilities
from warden_api.catalog import catalog_from_rows
from warden_api.content import ContentClient
from warden_api.extractor import ExtractionFailed, Extractor
from warden_api.firewall_client import FirewallClient, RunStart, ToolCallResult, ValueMeta
from warden_api.graph import Deps, build_graph, resume_graph, run_graph
from warden_api.my_access import is_my_access
from warden_api.skills import Selection, Skill
from warden_common.errors import WardenError

CAP = "CAPABILITY-SECRET-TOKEN"
CATALOG = catalog_from_rows(
    [
        {
            "tool_name": "mail.search",
            "description": "search",
            "input_schema": {
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"],
            },
            "risk": "low",
        },
        {
            "tool_name": "mail.send",
            "description": "send",
            "input_schema": {
                "type": "object",
                "properties": {"to": {"type": "string", "format": "email"}, "body": {}},
                "required": ["to"],
            },
            "risk": "high",
        },
        {
            "tool_name": "admin.nuke",
            "description": "outside the capability",
            "input_schema": {"type": "object"},
            "risk": "critical",
        },
    ]
)
TOOLS = ["mail.search", "mail.send"]


def allowed(vid: str) -> ToolCallResult:
    return ToolCallResult("allowed", tool_call_id="tc", output_value_id=vid)


def blocked(code: str = "SINK_INTEGRITY") -> ToolCallResult:
    return ToolCallResult("blocked", code=code, safe_message=f"msg for {code}")


class FakeFW(FirewallClient):
    def __init__(self, results: list[ToolCallResult], start_error: WardenError | None = None):
        super().__init__("http://fw", "s")
        self.results = list(results)
        self.calls: list[dict[str, Any]] = []
        self.derived: list[tuple[list[str], str, str, str]] = []
        self.ended = 0
        self.reissued: list[tuple[str, str, str]] = []
        self.reissue_error: WardenError | None = None
        self.start_error = start_error

    async def start_run(self, run_id: str, agent_id: str, user_id: str, query: str) -> RunStart:
        if self.start_error:
            raise self.start_error
        return RunStart(CAP, "v_query")

    async def end_run(self, run_id: str) -> None:
        self.ended += 1

    async def reissue_capability(self, run_id: str, agent_id: str, user_id: str) -> str:
        if self.reissue_error:
            raise self.reissue_error
        self.reissued.append((run_id, agent_id, user_id))
        return CAP

    async def toolcall(
        self,
        run_id: str,
        step: int,
        tool: str,
        args: dict[str, Any],
        capability: str,
        executor: str = "sandbox",
        approval_id: str | None = None,
    ) -> ToolCallResult:
        assert capability == CAP
        self.calls.append({"step": step, "tool": tool, "args": args, "approval_id": approval_id})
        return self.results.pop(0)

    async def derive(
        self,
        parents: list[str],
        content: str,
        value_type: str,
        producer_kind: str,
        run_id: str | None = None,
    ) -> str:
        self.derived.append((parents, content, value_type, producer_kind))
        return f"v_derived{len(self.derived)}"

    async def value_meta(
        self, value_id: str, ref: str | None = None, source: str | None = None
    ) -> ValueMeta:
        return ValueMeta(
            value_id,
            "tool_output",
            "text",
            "untrusted",
            "internal",
            ref=ref or f"${value_id}",
            source=source,
            length=5,
        )


class FakeContent(ContentClient):
    def __init__(self, data: dict[str, str]) -> None:
        super().__init__("http://fw", "s")
        self.data = data
        self.purposes: list[str] = []
        self.run_ids: list[str | None] = []
        self.denied: set[str] = set()  # value ids the run's user may not read

    async def read(
        self,
        value_id: str,
        purpose: str,
        run_id: str | None = None,
        viewer: str | None = None,
        declared: bool = False,
    ) -> str:
        self.purposes.append(purpose)
        self.run_ids.append(run_id)
        if value_id in self.denied and purpose != "extract":
            raise WardenError("READER_DENIED", "denied", 403)
        return self.data[value_id]


class FakeExtractor(Extractor):
    def __init__(self, vid: str = "v_ext", error: ExtractionFailed | None = None) -> None:
        self.vid, self.error = vid, error
        self.questions: list[str] = []

    async def extract(
        self,
        run_id: str,
        parents: list[str],
        schema: dict[str, Any],
        instruction: str,
        question: str = "",
        restricted: bool = False,
        used: list[str] | None = None,
        for_action: bool = False,
    ) -> str:
        self.questions.append(question)
        if self.error:
            raise self.error
        return self.vid


class FakePool:
    def __init__(self) -> None:
        self.sql: list[tuple[str, tuple[Any, ...]]] = []
        self.status: dict[str, str] = {}
        self.acted: list[str] = []  # tools of the run's calls that may have run

    async def execute(self, query: str, *args: Any) -> None:
        self.sql.append((query, args))
        keep = "SET status = CASE WHEN status = 'halted'" in query
        if ("SET status = $2::run_status" in query or keep) and not (
            keep and self.status.get(args[0]) == "halted"
        ):
            self.status[args[0]] = args[1]

    async def fetchval(self, query: str, *args: Any) -> Any:
        if "array_agg(td.tool_name)" in query:
            return self.acted or None
        if "SET status = 'failed', error = $2" in query:  # a refused reissue ends the run
            run_id, code, expect = args
            self.sql.append((query, (run_id, code, expect)))
            if self.status.get(run_id) not in expect:
                return None
            self.status[run_id] = "failed"
            self.sql.append(("ended_at = now()", (run_id, "failed", code)))
            return str(run_id)
        if "RETURNING status::text" in query:  # finalize: keeps a halted run halted
            await self.execute(query, *args)
            return str(self.status[args[0]]) if args[0] in self.status else None
        run_id, expect, new = args
        self.sql.append((query, (run_id, expect, new)))
        if self.status.get(run_id) not in expect:
            return None
        self.status[run_id] = new
        return str(run_id)

    def plans(self) -> list[tuple[Any, ...]]:
        return [a for q, a in self.sql if q.startswith("INSERT INTO plans")]

    def final(self) -> tuple[Any, ...]:
        return [a for q, a in self.sql if "ended_at = now()" in q][-1]


class Scripted:
    def __init__(self, plans: list[dict[str, Any]]) -> None:
        self.plans = list(plans)
        self.seen: list[dict[str, Any]] = []

    async def __call__(
        self,
        query: str,
        catalog: Any,
        metas: Any,
        planner: str,
        run_id: str | None = None,
        skills: Any = (),
        feedback: Any = (),
    ) -> dict[str, Any]:
        self.seen.append(
            {
                "tools": sorted(catalog.tools),
                "metas": metas,
                "skills": [k.name for k in skills],
                "feedback": list(feedback),
            }
        )
        return self.plans.pop(0)


MAIL = Skill("mail", "mail", tuple(TOOLS), ("mail",), "MAIL GUIDE")


async def select_all(query: str, capability: Any, approved: Any) -> Selection:
    """Scripted selection: the mail skill, narrowed like the real one."""
    tools = tuple(sorted(set(MAIL.tools) & set(capability) & set(approved)))
    if not tools:
        raise WardenError("NO_SKILL_MATCH", "no planner skill fits this request", 422)
    return Selection((MAIL,), tools, "trigger")


def make(
    plans: list[dict[str, Any]],
    results: list[ToolCallResult],
    data: dict[str, str] | None = None,
    extractor: FakeExtractor | None = None,
    start_error: WardenError | None = None,
    select: Any = select_all,
) -> tuple[Any, Deps, FakeFW, FakePool, Scripted, FakeContent]:
    fw, pool, planner = FakeFW(results, start_error), FakePool(), Scripted(plans)
    content = FakeContent(data or {})

    async def load() -> Any:
        return CATALOG

    saver = InMemorySaver()
    deps = Deps(
        fw, content, extractor or FakeExtractor(), pool, load, planner, select, {MAIL.name: MAIL}
    )
    return build_graph(deps, saver), deps, fw, pool, planner, content


def inputs(run_id: str = "run_1") -> Any:
    return {
        "run_id": run_id,
        "source": "web",
        "agent_id": "a",
        "user_id": "u",
        "query": "do it",
        "planner": "local",
        "capability_tools": TOOLS,
    }


def search(out: str = "r", query: Any = "x", sid: str = "s1") -> dict[str, Any]:
    return {
        "id": sid,
        "op": "call",
        "tool": "mail.search",
        "args": {"query": {"literal": query}},
        "out": out,
    }


def answer(*parts: Any) -> dict[str, Any]:
    return {"id": "a1", "op": "answer", "parts": list(parts)}


async def test_happy_path_with_events_and_no_content_in_checkpoint() -> None:
    # test_happy_path_two_calls_and_answer
    plan = {
        "steps": [
            search("r1", sid="s1"),
            search("r2", sid="s2"),
            answer({"literal": "Found: "}, {"ref": "$r2"}),
        ]
    }
    g, deps, fw, pool, _, content = make([plan], [allowed("v1"), allowed("v2")], {"v2": "hello"})
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "completed" and out["answer"] == "Found: hello"
    assert [p["from_retrieved_content"] for p in out["parts"]] == [False, True]
    assert [c["step"] for c in fw.calls] == [1, 2]
    assert fw.ended == 1 and await deps.capabilities.get("run_1") is None
    assert pool.plans()[0][5] is True and pool.final()[1] == "completed"
    assert set(content.purposes) == {"answer"}

    # test_no_capability_or_content_in_checkpoint
    canary = "CANARY-EMAIL-BODY-9f3"
    plan = {"steps": [search("r"), answer({"literal": "Hi "}, {"ref": "$r"})]}
    g, deps, _, _, _, _ = make([plan], [allowed("v1")], {"v1": canary})
    out = await run_graph(g, deps, inputs())
    assert out["answer"] == f"Hi {canary}" and CAP not in json.dumps(out)
    snap = await g.aget_state({"configurable": {"thread_id": "run_1"}})
    assert snap.values["answer"][1] == {"ref": "v1", "field": None, "from_retrieved_content": True}
    saver = g.checkpointer
    everything = repr((saver.storage, saver.blobs, saver.writes)) + json.dumps(
        snap.values, default=str
    )
    assert canary not in everything and CAP not in everything

    # test_planner_sees_narrowed_catalog_and_query_meta
    g, deps, _, _, planner, _ = make([{"steps": [search()]}], [allowed("v1")])
    await run_graph(g, deps, inputs())
    assert planner.seen[0]["tools"] == TOOLS  # admin.nuke is outside the capability
    assert planner.seen[0]["metas"][0].ref == "$query"

    # test_events_cover_an_approved_run_in_order
    plan = pending_plan()
    pend = ToolCallResult("pending_approval", approval_id="ap_1", safe_message="needs approval")
    g, deps, _, _, ev = traced([plan], [pend, allowed("v9")])
    await run_graph(g, deps, inputs())
    assert ev.kinds() == ["plan", "step_decided", "approval_requested"]  # paused: nothing repeats
    await resume_graph(g, deps, "run_1", "ap_1", "approved")
    assert ev.kinds() == [
        "plan",
        "step_decided",
        "approval_requested",
        "approval_decided",
        "step_result",
        "answer",
        "run_ended",
    ]
    by = {r["kind"]: r for r in ev.rows}
    assert (
        by["step_decided"]["decision"] == "pending_approval"
        and by["step_decided"]["tool"] == "mail.send"
    )
    assert by["approval_decided"]["decision"] == "approved"
    assert by["approval_requested"]["approval_id"] == "ap_1"
    assert by["approval_decided"]["approval_id"] == "ap_1"
    assert by["step_result"]["refs"][0]["value_id"] == "v9"
    assert by["run_ended"]["decision"] == "completed" and by["run_ended"]["code"] is None

    # test_events_carry_labels_never_content_or_arguments
    canary = "SECRET-CANARY-7731"
    plan = {"steps": [search("r", query=canary), answer({"ref": "$r"})]}
    g, deps, _, _, ev = traced([plan], [allowed("v1")], {"v1": canary})
    out = await run_graph(g, deps, inputs())
    assert out["answer"] == canary  # the caller gets it; the trace does not
    assert canary not in json.dumps(ev.rows, default=str)
    refs = [x for r in ev.rows for x in r.get("refs", [])]
    assert refs and all(
        set(x) - {"field"} == {"value_id", "label", "integrity", "confidentiality", "readers"}
        for x in refs
    )


async def test_block_and_failure_end_the_run() -> None:
    # test_block_ends_the_run_with_its_code_no_replan
    g, deps, fw, pool, planner, _ = make([{"steps": [search()]}], [blocked()])
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "failed" and out["error_code"] == "SINK_INTEGRITY"
    assert len(planner.seen) == 1 and len(fw.calls) == 1 and fw.ended == 1
    assert pool.final()[2] == "SINK_INTEGRITY"

    # test_failed_tool_outcome_ends_the_run
    res = ToolCallResult("failed", code="TOOL_ERROR", safe_message="tool failed")
    g, deps, _, _, planner, _ = make([{"steps": [search()]}], [res])
    out = await run_graph(g, deps, inputs())
    assert (
        out["status"] == "failed" and out["error_code"] == "TOOL_ERROR" and len(planner.seen) == 1
    )

    # test_stop_codes_end_the_run
    for code in ("RUN_HALTED", "RUN_ENDED", "BUNDLE_CHANGED"):
        g, deps, fw, _, planner, _ = make([{"steps": [search()]}], [blocked(code)])
        out = await run_graph(g, deps, inputs())
        assert out["status"] == "halted" and len(planner.seen) == 1 and len(fw.calls) == 1

    # test_finalize_keeps_a_status_the_firewall_set
    g, deps, _, pool, _, _ = make([{"steps": [search()]}], [blocked()])
    await run_graph(g, deps, inputs())
    assert "CASE WHEN status = 'halted'" in [q for q, _ in pool.sql if "ended_at" in q][-1]

    # test_events_for_a_block_use_the_firewalls_words
    g, deps, *_, ev = traced([{"steps": [search()]}], [blocked("SINK_INTEGRITY")])
    await run_graph(g, deps, inputs())
    assert ev.kinds() == ["plan", "step_decided", "run_ended"]
    assert ev.working() == [("plan", None), ("call", "mail.search")]  # the run page's status line
    d, end = ev.shown()[1], ev.shown()[2]
    assert (d["decision"], d["code"], d["message"]) == (
        "blocked",
        "SINK_INTEGRITY",
        "msg for SINK_INTEGRITY",
    )
    assert (end["decision"], end["code"]) == ("failed", "SINK_INTEGRITY")

    # test_events_for_a_tool_failure_and_a_rejected_approval
    res = ToolCallResult("failed", code="TOOL_ERROR", safe_message="tool failed")
    g, deps, *_, ev = traced([{"steps": [search()]}], [res])
    await run_graph(g, deps, inputs())
    assert ev.kinds() == ["plan", "step_decided", "step_result", "run_ended"]
    assert ev.shown()[2]["decision"] == "failed" and ev.shown()[2]["code"] == "TOOL_ERROR"
    pend = ToolCallResult("pending_approval", approval_id="ap_1")
    g, deps, *_, ev = traced([pending_plan()], [pend])
    await run_graph(g, deps, inputs())
    await resume_graph(g, deps, "run_1", "ap_1", "rejected")
    assert ev.kinds()[-2:] == ["approval_decided", "run_ended"]
    assert ev.rows[-2]["decision"] == "rejected" and ev.rows[-1]["code"] == "APPROVAL_REJECTED"


def pending_plan() -> dict[str, Any]:
    return {
        "steps": [
            {
                "id": "s1",
                "op": "call",
                "tool": "mail.send",
                "args": {"to": {"literal": "a@b.co"}},
                "out": "m",
            },
            answer({"literal": "Sent."}),  # a literal confirmation after a pure action
        ]
    }


async def test_approval_pause_and_resume() -> None:
    # test_pending_approval_interrupts_then_resubmits_with_approval_id
    pend = ToolCallResult("pending_approval", approval_id="ap_1")
    g, deps, fw, pool, _, _ = make([pending_plan()], [pend, allowed("v9")])
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "waiting_approval" and out["approval_id"] == "ap_1"
    assert any("waiting_approval" in a for _, a in pool.sql)
    out = await resume_graph(g, deps, "run_1", "ap_1", "approved")
    assert out["status"] == "completed"
    assert [c["approval_id"] for c in fw.calls] == [None, "ap_1"]
    assert fw.calls[0]["step"] == fw.calls[1]["step"]

    # test_rejected_approval_ends_the_run_without_resubmitting
    pend = ToolCallResult("pending_approval", approval_id="ap_1")
    g, deps, fw, _, planner, _ = make([pending_plan()], [pend])
    await run_graph(g, deps, inputs())
    out = await resume_graph(g, deps, "run_1", "ap_1", "rejected")
    assert out["status"] == "failed" and out["error_code"] == "APPROVAL_REJECTED"
    assert len(fw.calls) == 1 and len(planner.seen) == 1

    # test_resume_after_pending_with_field_arg_resubmits_identical_args
    plan = {
        "steps": [
            search("r"),
            {
                "id": "s2",
                "op": "call",
                "tool": "mail.send",
                "args": {"to": {"ref": "$r", "field": "addr"}},
                "out": "m",
            },
            answer({"literal": "Sent."}),
        ]
    }
    g, deps, fw, _, _, _ = make(
        [plan],
        [allowed("v1"), ToolCallResult("pending_approval", approval_id="ap_1"), allowed("v9")],
        {"v1": '{"addr": "a@b.co"}', "v_derived1": "a@b.co"},
    )
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "waiting_approval"
    out = await resume_graph(g, deps, "run_1", "ap_1", "approved")
    assert out["status"] == "completed"
    assert fw.calls[1]["args"] == fw.calls[2]["args"] == {"to": {"ref": "v_derived1"}}
    assert len(fw.derived) == 1  # not re-derived on resubmit

    # test_resume_guards
    pend = ToolCallResult("pending_approval", approval_id="ap_1")
    g, deps, fw, pool, _, _ = make([pending_plan()], [pend, allowed("v9")])
    await run_graph(g, deps, inputs())
    with pytest.raises(WardenError) as e:
        await resume_graph(g, deps, "run_1", "ap_other", "approved")
    assert e.value.code == "APPROVAL_MISMATCH" and pool.status["run_1"] == "waiting_approval"
    await resume_graph(g, deps, "run_1", "ap_1", "approved")
    with pytest.raises(WardenError) as e:  # finished: untouched
        await resume_graph(g, deps, "run_1", "ap_1", "approved")
    assert e.value.code == "RUN_ENDED" and pool.status["run_1"] == "completed"
    assert pool.final()[2] is None and len(fw.calls) == 2

    # test_concurrent_resumes_resubmit_once
    import asyncio

    pend = ToolCallResult("pending_approval", approval_id="ap_1")
    g, deps, fw, _, _, _ = make([pending_plan()], [pend, allowed("v9")])
    await run_graph(g, deps, inputs())
    res = await asyncio.gather(
        *(resume_graph(g, deps, "run_1", "ap_1", "approved") for _ in range(2)),
        return_exceptions=True,
    )
    assert sorted(type(r).__name__ for r in res) == ["WardenError", "dict"]
    assert len(fw.calls) == 2  # the pending call plus exactly one resubmit


async def test_invalid_plan_never_reaches_firewall() -> None:
    bad = {"steps": [{"id": "s1", "op": "call", "tool": "admin.nuke", "args": {}, "out": "x"}]}
    g, deps, fw, pool, planner, _ = make([bad, bad, bad], [])
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "failed" and out["error_code"] == "PLAN_INVALID"
    assert fw.calls == [] and pool.plans()[0][5] is False
    # exactly one second try, given the validator's codes and paths only (no text of the plan)
    assert len(planner.seen) == 2 and len(pool.plans()) == 2 and len(planner.plans) == 1
    assert planner.seen[0]["feedback"] == []
    assert {"code": "UNKNOWN_TOOL", "path": "/steps/0/tool"} in planner.seen[1]["feedback"]
    assert "admin" not in json.dumps(planner.seen[1]["feedback"])

    # a read plan that ends in a literal fact is rejected, then the second try may be right
    fact = {"steps": [search("r"), answer({"literal": "You get 15 vacation days."})]}
    good = {"steps": [search("r"), answer({"ref": "$r"})]}
    g, deps, fw, pool, planner, _ = make([fact, good], [allowed("v1")], {"v1": "28 days"})
    out = await run_graph(g, deps, inputs("run_f"))
    assert out["status"] == "completed" and out["answer"] == "28 days"
    assert planner.seen[1]["feedback"] == [{"code": "ANSWER_WITHOUT_REF", "path": "/steps"}]

    # a plan whose last step is not an answer gets one with the last result, added by the code
    g, deps, fw, pool, planner, _ = make([{"steps": [search("r")]}], [allowed("v1")], {"v1": "hi"})
    out = await run_graph(g, deps, inputs("run_g"))
    assert out["status"] == "completed" and out["answer"] == "hi" and len(planner.seen) == 1


async def test_firewall_unreachable() -> None:
    # test_firewall_unreachable_fails_run
    err = WardenError("FIREWALL_UNAVAILABLE", "firewall unreachable", 503)
    g, deps, fw, pool, planner, _ = make([], [], start_error=err)
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "failed" and out["error_code"] == "FIREWALL_UNAVAILABLE"
    assert pool.final()[2] == "FIREWALL_UNAVAILABLE" and fw.ended == 0 and not planner.seen

    # test_firewall_unreachable_mid_run_fails
    class Down(FakeFW):
        async def toolcall(self, *a: Any, **k: Any) -> ToolCallResult:
            raise WardenError("FIREWALL_UNAVAILABLE", "firewall unreachable", 503)

    g, deps, *_ = make([{"steps": [search()]}], [])
    deps.firewall = Down([])
    out = await run_graph(g, deps, inputs())
    assert out["error_code"] == "FIREWALL_UNAVAILABLE" and out["status"] == "failed"


def foreach_plan(mx: int) -> dict[str, Any]:
    return {
        "steps": [
            search("r"),
            {
                "id": "e",
                "op": "extract",
                "from": ["$r"],
                "schema": {"type": "array"},
                "instruction": "ids",
                "out": "ids",
            },
            {
                "id": "f",
                "op": "for_each",
                "over": "$ids",
                "as": "it",
                "max": mx,
                "body": [
                    {
                        "id": "b",
                        "op": "call",
                        "tool": "mail.search",
                        "args": {"query": {"ref": "$it"}},
                        "out": "o",
                    }
                ],
            },
            {**answer({"ref": "$ids"}), "id": "a9"},
        ]
    }


async def test_for_each_and_if_enum() -> None:
    # test_for_each_over_max_fails_closed_without_partial_run
    g, deps, fw, _, _, _ = make([foreach_plan(2)], [allowed("v1")], {"v_ext": '["a","b","c"]'})
    out = await run_graph(g, deps, inputs())
    assert out["error_code"] == "FOR_EACH_OVER_MAX" and out["status"] == "failed"
    assert len(fw.calls) == 1  # only the first search; the loop body never ran

    # test_for_each_runs_each_item_with_derived_values
    g, deps, fw, _, _, _ = make(
        [foreach_plan(3)],
        [allowed("v1"), allowed("o1"), allowed("o2")],
        {"v_ext": '["a","b"]', "v_derived1": "a", "v_derived2": "b"},
    )
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "completed" and len(fw.calls) == 3
    assert fw.calls[1]["args"]["query"] == {"ref": "v_derived1"}
    assert fw.derived[0][3] == "composed"

    # test_if_enum_picks_case_and_fails_closed_without_match
    g, deps, *_ = make([if_plan()], [allowed("v1")], {"v_ext": '"yes"'})
    assert (await run_graph(g, deps, inputs()))["answer"] == 'Y: "yes"'
    g, deps, *_ = make([if_plan()], [allowed("v1")], {"v_ext": '"maybe"'})
    out = await run_graph(g, deps, inputs("run_2"))
    assert out["status"] == "failed" and out["error_code"] == "IF_ENUM_NO_CASE"


def if_plan() -> dict[str, Any]:
    return {
        "steps": [
            search("r"),
            {
                "id": "e",
                "op": "extract",
                "from": ["$r"],
                "schema": {"enum": ["yes", "no"]},
                "instruction": "decide",
                "out": "d",
            },
            {
                "id": "i",
                "op": "if_enum",
                "value": "$d",
                "cases": {
                    "yes": [answer({"literal": "Y: "}, {"ref": "$d"})],
                    "no": [{**answer({"literal": "N: "}, {"ref": "$d"}), "id": "a2"}],
                },
            },
        ]
    }


async def test_ref_resolution_and_literal_data() -> None:
    # test_resolved_ref_validated_against_pinned_schema_at_call_time
    plan = {
        "steps": [
            search("r"),
            {
                "id": "s2",
                "op": "call",
                "tool": "mail.send",
                "args": {"to": {"ref": "$r"}},
                "out": "m",
            },
        ]
    }
    g, deps, fw, _, _, _ = make([plan], [allowed("v1")], {"v1": "not an email"})
    out = await run_graph(g, deps, inputs())
    assert out["error_code"] == "ARGS_INVALID_AT_CALL" and len(fw.calls) == 1

    # test_ref_looking_literal_is_data
    lit = {"ref": "$r"}
    plan = {
        "steps": [
            {
                "id": "s1",
                "op": "call",
                "tool": "mail.send",
                "args": {"to": {"literal": "a@b.co"}, "body": {"literal": lit}},
                "out": "m",
            }
        ]
    }
    g, deps, fw, _, _, _ = make([plan], [allowed("v1")])
    await run_graph(g, deps, inputs())
    assert fw.calls[0]["args"]["body"] == {"literal": lit}


async def test_extraction_and_planner_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    # test_extraction_failure_ends_the_run_with_a_stable_code_only
    plan = {
        "steps": [
            search("r"),
            {
                "id": "e",
                "op": "extract",
                "from": ["$r"],
                "schema": {"type": "string"},
                "instruction": "x",
                "out": "x",
            },
        ]
    }
    leak = ExtractionFailed("SECRET document text", "LLM_CONFIDENTIALITY_EXCEEDED")
    g, deps, _, pool, _, _ = make([plan], [allowed("v1")], extractor=FakeExtractor(error=leak))
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "failed" and out["error_code"] == "LLM_CONFIDENTIALITY_EXCEEDED"
    g, deps, _, pool, _, _ = make(
        [plan],
        [allowed("v1")],
        extractor=FakeExtractor(error=ExtractionFailed("SECRET document text")),
    )
    out = await run_graph(g, deps, inputs("run_3"))
    assert out["error_code"] == "EXTRACTION_FAILED" and "SECRET" not in json.dumps(pool.sql)

    # a busy model server is no extraction error: the run page never sees it in process, and in the
    # broker (a fence is set) the step goes back (Busy) instead of ending the run
    from warden_api.extractor import ModelBusy
    from warden_api.graph import FENCE
    from warden_api.stages import Busy

    busy = ModelBusy("gateway busy (503)")
    g, deps, _, pool, _, _ = make([plan], [allowed("v1")], extractor=FakeExtractor(error=busy))
    assert (await run_graph(g, deps, inputs("run_4")))["error_code"] == "EXTRACTION_FAILED"
    g, deps, _, pool, _, _ = make([plan], [allowed("v1")], extractor=FakeExtractor(error=busy))

    async def mine() -> bool:
        return True

    token = FENCE.set(mine)
    try:
        with pytest.raises(Busy):
            await g.ainvoke(inputs("run_5"), {"configurable": {"thread_id": "run_5"}})
    finally:
        FENCE.reset(token)

    # test_extract_gets_the_run_query_and_a_not_found_answer_is_not_saved
    ext = {
        **plan["steps"][1],
        "schema": {"type": "object", "properties": {"answer": {"type": "string"}}},
    }
    plan2 = {"steps": [plan["steps"][0], ext, answer({"ref": "$x", "field": "answer"})]}
    saved: list[str] = []

    async def fake_save(*a: Any, **k: Any) -> bool:
        saved.append("x")
        return True

    monkeypatch.setattr("warden_api.web.answer_cache.maybe_save", fake_save)
    monkeypatch.setattr("warden_api.graph._tools_of", lambda _p: set())  # a cacheable plan
    for text, n in (("Not found in the documents you can read.", 0), ("Four weeks.", 1)):
        ex = FakeExtractor("v_ext")
        data = {"v1": "m", "v_ext": json.dumps({"answer": text})}
        g, deps, *_ = make([plan2], [allowed("v1")], data, ex)
        deps.answers["run_1"] = SimpleNamespace(release=lambda: asyncio.sleep(0))
        out = await run_graph(g, deps, inputs())
        assert out["status"] == "completed" and ex.questions == ["do it"] and len(saved) == n

    # test_planner_failure_fails_run
    g, deps, _, _, _, _ = make([], [])

    async def boom(*a: Any, **k: Any) -> dict[str, Any]:
        raise WardenError("PLANNER_FAILED", "planner did not return a JSON plan", 502)

    deps.plan_fn = boom
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "failed" and out["error_code"] == "PLANNER_FAILED"


async def test_answer_rendering() -> None:
    # test_answer_field_and_trusted_marker
    class Trusted(FakeFW):
        async def value_meta(
            self, value_id: str, ref: str | None = None, source: str | None = None
        ) -> ValueMeta:
            m = await super().value_meta(value_id, ref, source)
            return ValueMeta(m.id, m.producer_kind, m.value_type, "trusted", "internal", ref=m.ref)

    plan = {"steps": [search("r"), answer({"ref": "$r", "field": "n"})]}
    g, deps, *_ = make([plan], [allowed("v1")], {"v1": '{"n": 7}'})
    deps.firewall = Trusted([allowed("v1")])
    out = await run_graph(g, deps, inputs())
    assert out["answer"] == "7" and out["parts"][0]["from_retrieved_content"] is False

    # test_structural_reads_use_control_and_answer_uses_answer_with_the_run
    plan = {"steps": [search("r"), answer({"ref": "$r"})]}
    g, deps, _, _, _, content = make([plan], [allowed("v1")], {"v1": "hi"})
    await run_graph(g, deps, inputs())
    assert content.purposes == ["answer"] and content.run_ids == ["run_1"]
    g, deps, _, _, _, content = make(
        [foreach_plan(3)], [allowed("v1"), allowed("o1")], {"v_ext": '["a"]', "v_derived1": "a"}
    )
    await run_graph(g, deps, inputs("run_2"))
    assert "control" in content.purposes and content.purposes.count("answer") == 1  # the end
    assert set(content.run_ids) == {"run_2"}

    # test_denied_answer_part_is_withheld_and_run_completes
    plan = {"steps": [search("r"), answer({"literal": "A: "}, {"ref": "$r"})]}
    g, deps, _, _, _, content = make([plan], [allowed("v1")], {"v1": "SECRET-BODY"})
    content.denied = {"v1"}
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "completed" and out["answer"] == "A: "
    assert out["parts"][1] == {"withheld": "READER_DENIED", "from_retrieved_content": True}
    assert "SECRET-BODY" not in json.dumps(out)

    # test_deeply_nested_field_part_is_withheld_and_run_still_finalized
    nested = '{"a":' + "[" * 100000 + "]" * 100000 + "}"
    plan = {"steps": [search("r"), answer({"literal": "x"}, {"ref": "$r", "field": "a"})]}
    g, deps, fw, pool, _, _ = make([plan], [allowed("v1")], {"v1": nested})
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "completed" and out["answer"] == "x"
    assert out["parts"][1] == {"withheld": "FIELD_UNAVAILABLE", "from_retrieved_content": True}
    assert fw.ended == 1 and pool.status["run_1"] == "completed"

    # test_finalize_records_run_even_if_rendering_raises
    plan = {"steps": [search("r"), answer({"ref": "$r"})]}
    g, deps, fw, pool, _, content = make([plan], [allowed("v1")], {"v1": "x"})

    async def boom(*a: Any, **k: Any) -> str:
        raise RuntimeError("SECRET")

    content.read = boom  # type: ignore[method-assign]
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "failed" and out["error_code"] == "INTERNAL_ERROR"
    assert (
        fw.ended == 1
        and pool.status["run_1"] == "failed"
        and await deps.capabilities.get("run_1") is None
    )


async def test_unexpected_exception_finalizes_run() -> None:
    g, deps, fw, pool, _, _ = make([{"steps": [search()]}], [])

    async def boom(*a: Any, **k: Any) -> ToolCallResult:
        raise RuntimeError("SECRET detail")

    fw.toolcall = boom  # type: ignore[method-assign]
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "failed" and out["error_code"] == "INTERNAL_ERROR"
    assert fw.ended == 1 and await deps.capabilities.get("run_1") is None
    assert "SECRET" not in json.dumps(pool.sql, default=str)


async def test_resume_after_restart_reissue() -> None:
    # test_resume_without_capability_reissues_and_continues
    pend = ToolCallResult("pending_approval", approval_id="ap_1")
    g, deps, fw, _, _, _ = make([pending_plan()], [pend, allowed("v9")])
    await run_graph(g, deps, inputs())
    deps.capabilities = MemoryCapabilities()  # an api restart
    out = await resume_graph(g, deps, "run_1", "ap_1", "approved")
    assert out["status"] == "completed" and fw.reissued == [("run_1", "a", "u")]
    assert [c["approval_id"] for c in fw.calls] == [None, "ap_1"]

    # test_refused_reissue_ends_the_run_with_the_firewalls_code
    pend = ToolCallResult("pending_approval", approval_id="ap_1")
    g, deps, fw, pool, _, _ = make([pending_plan()], [pend])
    deps.events = ev = FakeEvents()
    await run_graph(g, deps, inputs())
    deps.capabilities = MemoryCapabilities()
    fw.reissue_error = WardenError("AGENT_SUSPENDED", "agent is suspended", 403)
    with pytest.raises(WardenError) as e:
        await resume_graph(g, deps, "run_1", "ap_1", "approved")
    assert e.value.code == "AGENT_SUSPENDED"
    assert fw.ended == 1 and pool.status["run_1"] == "failed" and len(fw.calls) == 1
    assert pool.final()[-1] == "AGENT_SUSPENDED"
    assert ev.rows[-1]["kind"] == "run_ended" and ev.rows[-1]["code"] == "AGENT_SUSPENDED"

    # test_rejected_or_expired_approval_needs_no_capability_after_a_restart
    for decision, code in (("rejected", "APPROVAL_REJECTED"), ("expired", "APPROVAL_TIMEOUT")):
        pend = ToolCallResult("pending_approval", approval_id="ap_1")
        g, deps, fw, _, _, _ = make([pending_plan()], [pend])
        await run_graph(g, deps, inputs())
        deps.capabilities = MemoryCapabilities()
        fw.reissue_error = WardenError("AGENT_SUSPENDED", "agent is suspended", 403)  # not asked
        out = await resume_graph(g, deps, "run_1", "ap_1", decision)  # type: ignore[arg-type]
        assert out["error_code"] == code and fw.reissued == [] and fw.ended == 1


async def test_denied_control_read_fails_the_run() -> None:
    g, deps, _, _, _, content = make([foreach_plan(3)], [allowed("v1")], {"v_ext": '["a"]'})
    content.denied = {"v_ext"}
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "failed" and out["error_code"] == "READER_DENIED"


async def test_summary_status_is_the_stored_one_and_locks_are_pruned() -> None:
    g, deps, _, pool, _, _ = make([{"steps": [search()]}], [blocked()])
    pool.status["run_1"] = "halted"  # the firewall halted the run
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "halted" and out["error_code"] == "SINK_INTEGRITY"
    pend = ToolCallResult("pending_approval", approval_id="ap_1")
    g, deps, *_ = make([pending_plan()], [pend, allowed("v9")])
    await run_graph(g, deps, inputs("run_2"))
    await resume_graph(g, deps, "run_2", "ap_1", "approved")
    assert "run_2" not in deps.locks


async def test_skills_selection() -> None:
    # test_skills_are_recorded_and_given_to_the_planner
    g, deps, _, pool, planner, _ = make([pending_plan()], [allowed("v1")])
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "completed"
    assert planner.seen[0]["skills"] == ["mail"]
    row = pool.plans()[0]
    assert row[7] == ["mail"] and row[8] == "trigger"

    # test_no_skill_match_ends_the_run_before_planning
    async def none(query: str, capability: Any, approved: Any) -> Selection:
        raise WardenError("NO_SKILL_MATCH", "no planner skill fits this request", 422)

    g, deps, fw, pool, planner, _ = make([], [], select=none)
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "failed" and out["error_code"] == "NO_SKILL_MATCH"
    assert planner.seen == [] and fw.calls == [] and pool.plans() == [] and fw.ended == 1

    # test_tool_outside_the_selection_is_plan_invalid_without_retry
    async def only_search(query: str, capability: Any, approved: Any) -> Selection:
        return Selection((MAIL,), ("mail.search",), "trigger")

    send = {
        "id": "s1",
        "op": "call",
        "tool": "mail.send",  # in the capability and the catalog, but not selected
        "args": {"to": {"literal": "a@b.test"}},
        "out": "r",
    }
    g, deps, fw, pool, planner, _ = make(
        [{"steps": [send]}, {"steps": [send]}], [], select=only_search
    )
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "failed" and out["error_code"] == "PLAN_INVALID"
    assert planner.seen[0]["tools"] == ["mail.search"] and len(planner.seen) == 2  # one retry
    assert fw.calls == [] and pool.plans()[0][5] is False
    assert "UNKNOWN_TOOL" in pool.plans()[0][6]

    # test_unknown_selected_skill_fails_closed_before_planning
    g, deps, _, _, planner, _ = make([{"steps": []}], [])
    deps.skills = {}  # the selection names a skill this process does not have
    out = await run_graph(g, deps, inputs())
    assert out["error_code"] == "SKILLS_INVALID" and planner.seen == []


class FakeEvents:
    """The trace sink: records what the graph would append to run_events."""

    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []

    async def emit(self, run_id: str, kind: str, **fields: Any) -> int:
        self.rows.append({"run_id": run_id, "kind": kind, **fields})
        return len(self.rows)

    def kinds(self) -> list[str]:
        return [r["kind"] for r in self.rows if r["kind"] != "working"]  # progress notes aside

    def shown(self) -> list[dict[str, Any]]:
        return [r for r in self.rows if r["kind"] != "working"]

    def working(self) -> list[tuple[str, str | None]]:
        return [(r["decision"], r.get("tool")) for r in self.rows if r["kind"] == "working"]


def traced(*a: Any, **k: Any) -> tuple[Any, Deps, FakeFW, FakePool, FakeEvents]:
    g, deps, fw, pool, _, _ = make(*a, **k)
    deps.events = events = FakeEvents()
    return g, deps, fw, pool, events


async def test_events_at_run_end_on_timeout_and_invalid_plan() -> None:
    bad = {"steps": [{"id": "s1", "op": "call", "tool": "admin.nuke", "args": {}, "out": "x"}]}
    g, deps, *_, ev = traced([bad, bad], [])
    await run_graph(g, deps, inputs())
    assert ev.kinds() == ["plan", "plan", "run_ended"] and ev.shown()[-1]["code"] == "PLAN_INVALID"

    async def slow(*_a: Any, **_k: Any) -> dict[str, Any]:
        await asyncio.sleep(5)
        return {}

    g, deps, *_, ev = traced([{"steps": [search()]}], [allowed("v1")])
    deps.plan_fn = slow
    out = await run_graph(g, deps, inputs("run_t"), timeout=0.05)
    assert out["error_code"] == "RUN_TIMEOUT"
    assert ev.kinds() == ["run_ended"] and ev.shown()[0]["code"] == "RUN_TIMEOUT"


async def test_trace_failure_never_stops_a_run(monkeypatch: pytest.MonkeyPatch) -> None:
    # test_a_failing_trace_never_stops_a_run
    class Broken:
        async def emit(self, *a: Any, **k: Any) -> int:
            raise RuntimeError("redis down")

    g, deps, *_ = make([pending_plan()], [allowed("v1")])
    deps.events = Broken()
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "completed" and out["answer"] == "Sent."

    # test_non_web_runs_write_only_the_end_marker
    g, deps, *_, ev = traced([pending_plan()], [allowed("v1")])
    inp = inputs()
    inp["source"] = "service"
    await run_graph(g, deps, inp)
    # plan, decision and result events (and their label lookups) are skipped; run_ended is a
    # no-op in RunEvents for a non-web run
    assert ev.kinds() == ["run_ended"]

    # test_per_step_spans_share_one_trace_and_carry_no_content
    from langfuse import Langfuse
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    from warden_common.tracing import mask_value

    mem = InMemorySpanExporter()
    # the in-memory exporter replaces Langfuse's own: nothing leaves the process
    lf = Langfuse(
        public_key="pk-span-test",
        secret_key="sk",
        base_url="http://127.0.0.1:9",  # never the cloud, even if the exporter changes
        span_exporter=mem,
        mask=mask_value,
    )
    monkeypatch.setattr("warden_common.tracing.get_langfuse", lambda: lf)
    canary = "SPAN-CANARY-5521"
    plan = {
        "steps": [
            search("r", query=canary),
            {
                "id": "e",
                "op": "extract",
                "from": ["$r"],
                "schema": {"type": "string"},
                "instruction": f"find {canary}",
                "out": "x",
            },
            {
                "id": "m",
                "op": "call",
                "tool": "mail.send",
                "args": {"to": {"literal": "a@b.co"}, "body": {"literal": canary}},
                "out": "m",
            },
            answer({"literal": canary}),
        ]
    }
    pend = ToolCallResult("pending_approval", approval_id="ap_1")
    g, deps, _, _, _, _ = make([plan], [allowed("v1"), pend, allowed("v9")], {"v1": canary})
    from warden_common.tracing import (
        add_trace_tag,
        llm_trace_meta,
        parse_traceparent,
        run_trace,
        traceparent_headers,
    )

    with run_trace("warden run · ops-assistant", "priya", "run_1", ["ops-assistant"]) as root_obs:
        ids = llm_trace_meta("plan")  # what the api sends the gateway from inside a step
        tp = parse_traceparent(traceparent_headers()["traceparent"])  # and the firewall
        await run_graph(g, deps, inputs())
        out = await resume_graph(g, deps, "run_1", "ap_1", "approved")
        add_trace_tag(root_obs, "status:completed")
    assert out["status"] == "completed"
    lf.flush()
    spans = mem.get_finished_spans()
    names = [s.name for s in spans]
    for want in (
        "plan",
        "tool · mail.search → allowed",
        "extract · mail.search",
        "tool · mail.send → waiting approval",
        "approval wait",
        "answer",
    ):
        assert want in names, names
    assert len({s.context.trace_id for s in spans}) == 1  # one trace, the run's
    root = next(s for s in spans if s.name == "warden run · ops-assistant")
    assert "extract · r" not in names  # named by source tool, never by a plan-chosen reference
    assert all(s.parent is not None for s in spans if s is not root)
    ra = dict(root.attributes or {})  # trace name, session, user and tags (agent, final status)
    assert ra["langfuse.trace.name"] == "warden run · ops-assistant"
    assert ra["session.id"] == "run_1" and ra["user.id"] == "priya"
    assert set(cast(Sequence[str], ra["langfuse.trace.tags"])) == {
        "ops-assistant",
        "status:completed",
    }
    trace_hex = format(root.context.trace_id, "032x")
    assert ids["existing_trace_id"] == trace_hex and ids["generation_name"] == "plan"
    assert tp is not None and tp[0] == trace_hex and len(ids["parent_observation_id"]) == 16
    send = next(s for s in spans if s.name == "tool · mail.send → waiting approval")
    attrs = {k: v for k, v in (send.attributes or {}).items() if "metadata" in k}
    assert "pending_approval" in str(attrs) and "high" in str(attrs)
    waits = [s for s in spans if s.name == "approval wait"]
    assert len(waits) == 2 and all("ap_1" in str(w.attributes) for w in waits)
    assert canary not in repr([(s.name, dict(s.attributes or {}), s.events) for s in spans])
    sa = dict(send.attributes or {})
    assert sa["langfuse.observation.level"] == "WARNING"  # approval required
    assert sa["langfuse.observation.metadata.approval_id"] == '"ap_1"'
    assert dict(waits[0].attributes or {})["langfuse.observation.level"] == "WARNING"

    # test_a_denied_call_is_flagged_and_leaks_no_value  (the canary is the body and the planner's
    # instruction; neither a span name, attribute, input nor output may carry it or the address)
    from warden_api.spans import outcome_of, run_tags
    from warden_common.tracing import flag_trace, score_outcome, set_trace_metadata

    mem.clear()
    two = {
        "steps": [
            search("r", query=canary),
            {
                "id": "m",
                "op": "call",
                "tool": "mail.send",
                "args": {"to": {"literal": "leakcanary-7731@evil.example"}, "body": {"ref": "$r"}},
                "out": "m",
            },
        ]
    }
    g, deps, *_ = make([two], [allowed("v1"), blocked("GROUP_REQUIRED")], {"v1": canary})
    with run_trace("warden run · ops-assistant", "bob", "run_2", ["ops-assistant"]) as root2:
        out = await run_graph(g, deps, inputs("run_2"))
        set_trace_metadata(root2, {"end_code": "GROUP_REQUIRED", "denied": 1})
    assert out["status"] == "failed" and out["error_code"] == "GROUP_REQUIRED"
    lf.flush()
    spans = mem.get_finished_spans()
    den = next(s for s in spans if s.name == "tool · mail.send → denied GROUP_REQUIRED")
    da = dict(den.attributes or {})
    assert da["langfuse.observation.level"] == "ERROR"
    assert da["langfuse.observation.status_message"] == "GROUP_REQUIRED: msg for GROUP_REQUIRED"
    assert da["langfuse.observation.metadata.code"] == '"GROUP_REQUIRED"'
    assert da["langfuse.observation.metadata.risk_tier"] == '"high"'
    summary = json.loads(cast(str, da["langfuse.observation.input"]))
    assert [(a["name"], a["source"]) for a in summary["args"]] == [
        ("to", "literal"),
        ("body", "value"),
    ]
    assert summary["args"][1]["integrity"] == "untrusted"
    seen = repr([(s.name, dict(s.attributes or {}), s.events) for s in spans])
    assert canary not in seen and "leakcanary-7731@evil.example" not in seen
    assert (
        dict(next(s for s in spans if s.parent is None).attributes or {})[
            "langfuse.trace.metadata.end_code"
        ]
        == "GROUP_REQUIRED"
    )

    class Root:
        def __init__(self) -> None:
            self.calls: list[Any] = []

        def update(self, **kw: Any) -> None:
            self.calls.append(kw)

    r = Root()
    flag_trace(r, "ERROR", "GROUP_REQUIRED: msg")
    assert r.calls == [{"level": "ERROR", "status_message": "GROUP_REQUIRED: msg"}]
    await score_outcome("0" * 32, "blocked")  # Langfuse off or all-zero id: nothing is sent
    assert outcome_of("failed", "GROUP_REQUIRED", [{"code": "GROUP_REQUIRED"}]) == "blocked"
    assert outcome_of("failed", "NO_SKILL_MATCH", []) == "blocked"
    assert outcome_of("failed", "PLANNER_FAILED", []) == "failed"
    for infra in ("EXECUTION_FAILED", "TOOL_ERROR", "SANDBOX_UNAVAILABLE", "RAG_UNAVAILABLE"):
        assert outcome_of("failed", infra, [{"code": infra}]) == "failed"  # never `blocked`
    assert outcome_of("failed", "OUTPUT_SHAPE_MISMATCH", [{"code": "x"}]) == "blocked"
    assert outcome_of("waiting_approval", "", []) == "approval"
    assert outcome_of("completed", "", []) == "allowed"
    tags = run_tags(
        "blocked", "failed", "GROUP_REQUIRED", [("allow", []), ("deny", ["GROUP_REQUIRED:hr"])]
    )
    assert tags == ["status:failed", "blocked", "code:GROUP_REQUIRED"]
    t2 = run_tags(
        "approval", "waiting_approval", "", [("require_approval", ["EXTERNAL_RECIPIENT"])]
    )
    assert t2 == ["approval-required", "code:EXTERNAL_RECIPIENT"]  # no interim status tag
    assert "approval-rejected" in run_tags("blocked", "failed", "APPROVAL_REJECTED", [])
    assert "redacted" in run_tags("allowed", "completed", "", [("allow_redacted", [])])

    # test_trace_summary_reads_are_best_effort  (_finish_trace, _policy_meta, _approval_facts,
    # score_outcome): counts and tags from audit rows, the last approval's reasons, failures swallowed
    import httpx
    from warden_api import graph as graph_mod
    from warden_api import runs as runs_mod
    from warden_api.executor import Executor
    from warden_common import tracing as tracing_mod

    monkeypatch.setattr(runs_mod, "tracing_enabled", lambda: True)
    monkeypatch.setattr(graph_mod, "tracing_enabled", lambda: True)

    class Otel:
        def __init__(self) -> None:
            self.attributes: dict[str, Any] = {}

        def set_attribute(self, k: str, v: Any) -> None:
            self.attributes[k] = v

    class TraceRoot:
        trace_id = "ab" * 16

        def __init__(self) -> None:
            self._otel_span: Any = Otel()
            self.updates: list[Any] = []

        def update(self, **kw: Any) -> None:
            self.updates.append(kw)

    class RowPool:
        def __init__(self, rows: Any, fail: bool = False) -> None:
            self.rows, self.fail = rows, fail

        async def fetch(self, q: str, *a: Any) -> Any:
            if self.fail:
                raise RuntimeError("pool exhausted")
            return self.rows

        async def fetchrow(self, q: str, *a: Any) -> Any:
            if self.fail:
                raise RuntimeError("pool exhausted")
            return self.rows

        async def fetchval(self, q: str, *a: Any) -> Any:
            if self.fail:
                raise RuntimeError("pool exhausted")
            return self.rows

    def rp(*a: Any, **k: Any) -> Any:
        return RowPool(*a, **k)

    audit = [
        {"effect": "require_approval", "reasons": ["EXTERNAL_RECIPIENT"]},
        {"effect": "allow", "reasons": ["APPROVAL_GRANTED:ap_1"]},
        {"effect": "require_approval", "reasons": ["LITERAL_SENSITIVE:body"]},
    ]
    lroot = TraceRoot()
    out = {"status": "waiting_approval", "error_code": "", "blocked": []}
    await runs_mod._finish_trace(rp(audit), lroot, "run_1", out)
    meta = {
        k.rsplit(".", 1)[1]: v for k, v in lroot._otel_span.attributes.items() if "metadata" in k
    }
    assert (meta["decisions"], meta["approvals"], meta["allowed"]) == ("3", "2", "1")
    assert lroot._otel_span.attributes["langfuse.trace.tags"] == [
        "approval-required", "code:EXTERNAL_RECIPIENT", "code:LITERAL_SENSITIVE",
    ]  # fmt: skip
    assert lroot.updates == [
        {"level": "WARNING", "status_message": "approval required: LITERAL_SENSITIVE"}  # last one
    ]
    lroot = TraceRoot()  # a failed tool is `failed`, ERROR, and a broken database changes nothing
    bad = {"status": "failed", "error_code": "TOOL_ERROR", "blocked": [{"safe_message": "m"}]}
    await runs_mod._finish_trace(rp(None, fail=True), lroot, "run_1", bad)
    assert lroot.updates[0]["level"] == "ERROR" and "outcome" in str(lroot._otel_span.attributes)
    assert lroot._otel_span.attributes["langfuse.trace.metadata.outcome"] == "failed"
    assert await runs_mod._policy_meta(rp({"name": "ops", "version": "1.1"}), "r") == {
        "policy": "ops", "policy_version": "1.1",
    }  # fmt: skip
    assert await runs_mod._policy_meta(rp(None, fail=True), "r") == {}
    d_: Any = SimpleNamespace(pool=rp('{"reasons": ["A:b"], "decided_by": "dana"}'))
    assert await graph_mod._approval_facts(d_, "ap_1") == {"reasons": ["A:b"], "decided_by": "dana"}
    d_.pool = rp(None, fail=True)
    assert await graph_mod._approval_facts(d_, "ap_1") == {}
    ex = Executor.__new__(Executor)  # an argument name the schema does not declare shows as "?"
    ex._metas = {}
    tool = CATALOG.get("mail.send")
    assert tool is not None
    arg = ex._arg_summary(tool, {"canary-name-4471": {"literal": 1}})
    assert arg == [{"name": "?", "source": "literal"}]

    sent: list[dict[str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        sent.append({"url": str(req.url), "body": json.loads(req.content)})
        return httpx.Response(207)

    real = httpx.AsyncClient
    monkeypatch.setattr(
        "httpx.AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw)
    )
    for k, v in (("LANGFUSE_PUBLIC_KEY", "pk"), ("LANGFUSE_SECRET_KEY", "sk")):
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("LANGFUSE_HOST", "http://localhost:13000")
    await tracing_mod.score_outcome("ab" * 16, "approval")
    await tracing_mod.score_outcome("ab" * 16, "blocked")
    score_ids = {x["body"]["batch"][0]["body"]["id"] for x in sent}
    assert score_ids == {"ab" * 16 + "-policy_outcome"}  # one score per trace: the last replaces
    monkeypatch.setenv("LANGFUSE_HOST", "https://cloud.langfuse.com")
    await tracing_mod.score_outcome("ab" * 16, "blocked")
    assert len(sent) == 2  # a cloud host is never contacted
    monkeypatch.setenv("LANGFUSE_HOST", "http://localhost:13000")
    monkeypatch.setattr("httpx.AsyncClient", lambda **kw: 1 / 0)
    await tracing_mod.score_outcome("ab" * 16, "blocked")  # a failing client changes nothing

    # test_span_updates_are_best_effort
    from warden_api.spans import Span

    class BrokenSpan:
        def update(self, **_: Any) -> None:
            raise RuntimeError("sdk changed")

    Span(BrokenSpan()).set(code="X")
    Span(BrokenSpan()).rename("n")
    Span(BrokenSpan()).flag("ERROR", "X: y")
    Span(BrokenSpan()).io(input={"a": 1})


async def test_my_access_answers_without_planner(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake(db: Any, user: str) -> str:
        assert user == "u"
        return "Groups: All staff (group:all-staff)"

    monkeypatch.setattr("warden_api.graph.my_access_text", fake)
    g, deps, fw, pool, planner, _ = make([], [])
    start = inputs()
    start["query"] = "Which groups am I in?"
    out = await run_graph(g, deps, start, timeout=5)
    assert out["status"] == "completed" and out["answer"] == "Groups: All staff (group:all-staff)"
    assert not planner.seen and fw.calls == [] and fw.ended == 1
    assert pool.final()[1] == "completed"

    assert all(
        is_my_access(q)
        for q in ["what access do I have?", "My groups", "which team am I in", "list my roles"]
    )

    # a greeting gets the fixed help text: no planner, no tool, no model
    from warden_api.my_access import HELP_TEXT, is_greeting

    g, deps, fw, pool, planner, _ = make([], [])
    hello = inputs()
    hello["query"] = "Hello!"
    out = await run_graph(g, deps, hello, timeout=5)
    assert out["status"] == "completed" and out["answer"] == HELP_TEXT
    assert not planner.seen and fw.calls == [] and fw.ended == 1
    assert is_greeting("hi there") and not is_greeting("hi, what is my salary?")

    # a database error fails the run closed and still ends the firewall run
    async def boom(db: Any, user: str) -> str:
        raise RuntimeError("db down")

    monkeypatch.setattr("warden_api.graph.my_access_text", boom)
    g, deps, fw, pool, planner, _ = make([], [])
    out = await run_graph(g, deps, start, timeout=5)
    assert out["status"] == "failed" and out["error_code"] == "INTERNAL_ERROR"
    assert fw.ended == 1 and not planner.seen

    assert not any(
        is_my_access(q)
        for q in [
            "send my groups' notes to bob",
            "what is the weather",
            "summarize the access policy doc for my team and email it to dana",
            "what is my role in incident response",
        ]
    )


def test_a_restricted_plan_is_never_saved_as_an_answer() -> None:
    from warden_api.web.answer_cache import restricted_plan

    ok = {"steps": [{"op": "extract", "restricted": False}, {"op": "answer"}]}
    assert not restricted_plan(ok)
    assert restricted_plan({"steps": [{"op": "extract", "restricted": True}]})
    assert restricted_plan(None)  # an unreadable plan is not saved either


async def test_a_confirmed_run_declares_every_extract_restricted_before_the_plan_is_recorded() -> (
    None
):
    ext = {"op": "extract", "from": ["$r"], "schema": {"type": "string"}, "instruction": "x"}
    plan = {"steps": [search("r"), {"id": "e", "out": "x", **ext}]}
    for run_id, confirmed in (("run_c", True), ("run_n", False)):
        g, deps, _, pool, _, _ = make([plan], [allowed("v1")], {"v1": "d"})
        await run_graph(g, deps, cast(Any, dict(inputs(run_id), restricted=confirmed)))
        recorded = json.loads(pool.plans()[0][3])
        extracts = [x for x in recorded["steps"] if x["op"] == "extract"]
        assert [x.get("restricted") for x in extracts] == [True if confirmed else None]
        assert plan["steps"][1].get("restricted") is None  # the planner's own plan is not changed
    from warden_api.graph import _declare_restricted

    nested: dict[str, Any] = {
        "steps": [{"op": "for_each", "body": [dict(ext, schema={"op": "extract"}), {"op": "call"}]}]
    }
    _declare_restricted(nested)
    body = nested["steps"][0]["body"]
    assert body[0]["restricted"] is True and "restricted" not in body[1]


class CountingFW(FirewallClient):
    """The firewall as seen by one tool step: counts the calls that would reach the tool."""

    def __init__(self, outcome: Any, send_error: WardenError | None = None) -> None:
        super().__init__("http://fw", "s")
        self.sent: list[int] = []
        self.asked = 0
        self._outcome, self._send_error = outcome, send_error

    async def toolcall(self, run_id: str, step: int, *a: Any, **k: Any) -> ToolCallResult:
        self.sent.append(step)
        if self._send_error is not None and len(self.sent) == 1:
            raise self._send_error
        return ToolCallResult("allowed", output_value_id="v_new")

    async def call_outcome(self, run_id: str, step: int) -> Any:
        self.asked += 1
        if isinstance(self._outcome, Exception):
            raise self._outcome
        return self._outcome


async def _send(fw: CountingFW, attempt: int, approval_id: str | None = None) -> ToolCallResult:
    from warden_api.executor import Executor

    none = cast(Any, None)
    ex = Executor(fw, none, none, none, lambda _r: "cap", "run_1", attempt=attempt)
    return await ex._send_call("run_1", 7, "mail.send", {}, False, approval_id, none)


async def test_a_repeated_tool_step_asks_the_firewall_before_it_sends() -> None:
    from warden_api.executor import RunStop, StepRetry
    from warden_api.firewall_client import CallOutcome as O

    # the first try: sent once, the outcome route is not needed
    fw = CountingFW(O("none"))
    assert (await _send(fw, 1)).status == "allowed" and (fw.sent, fw.asked) == ([7], 0)
    # tried before, never started: sent (same step number)
    fw = CountingFW(O("none"))
    await _send(fw, 2)
    assert (fw.sent, fw.asked) == ([7], 1)
    # it already finished: its stored value is used, nothing is sent
    fw = CountingFW(O("done", changes=True, output_value_id="v_done"))
    res = await _send(fw, 2)
    assert (res.output_value_id, fw.sent) == ("v_done", [])
    # it failed: the run ends with its code, never sent again
    fw = CountingFW(O("failed", code="TOOL_ERROR"))
    with pytest.raises(RunStop) as e:
        await _send(fw, 2)
    assert (e.value.code, fw.sent) == ("TOOL_ERROR", [])
    # it waits at an approval: the pause, not a second call
    fw = CountingFW(O("pending_approval", approval_id="ap_1"))
    assert (await _send(fw, 2)).status == "pending_approval" and fw.sent == []
    # unknown and it changes something: the run ends, nothing is sent
    fw = CountingFW(O("unknown", changes=True))
    with pytest.raises(RunStop) as e:
        await _send(fw, 3)
    assert (e.value.code, fw.sent) == ("TOOL_OUTCOME_UNKNOWN", [])
    # unknown and it only reads: sent again, under a step number of its own
    fw = CountingFW(O("unknown", changes=False))
    await _send(fw, 2)
    assert len(fw.sent) == 1 and fw.sent[0] != 7
    # the outcome route fails: nothing is sent, the step is left to its next try
    fw = CountingFW(WardenError("FIREWALL_UNAVAILABLE", "down", 503))
    with pytest.raises(StepRetry):
        await _send(fw, 2)
    assert fw.sent == []
    # the resubmit after an approval, tried before: the approval was used and the call went out,
    # so its stored value is taken and nothing is sent (never APPROVAL_MISMATCH for a sent mail)
    fw = CountingFW(O("done", changes=True, output_value_id="v_done"))
    res = await _send(fw, 2, "ap_1")
    assert (res.output_value_id, fw.sent) == ("v_done", [])
    # the approval is approved and not yet used: this is the resubmit, sent once
    fw = CountingFW(O("pending_approval", approval_id="ap_1"))
    assert (await _send(fw, 2, "ap_1")).status == "allowed" and fw.sent == [7]
    # a call that may have run and changes something is never sent again
    fw = CountingFW(O("unknown", changes=True))
    with pytest.raises(RunStop):
        await _send(fw, 2, "ap_1")
    assert fw.sent == []


async def test_a_lost_answer_is_not_a_reason_to_send_again() -> None:
    from warden_api.executor import RunStop
    from warden_api.firewall_client import CallOutcome as O

    lost = WardenError("FIREWALL_UNAVAILABLE", "timeout", 503)
    fw = CountingFW(O("unknown", changes=True), send_error=lost)  # the call may have run
    with pytest.raises(RunStop) as e:
        await _send(fw, 1)
    assert (e.value.code, fw.sent, fw.asked) == ("TOOL_OUTCOME_UNKNOWN", [7], 1)
    fw = CountingFW(O("none"), send_error=lost)  # it never started: one more send is safe
    assert (await _send(fw, 1)).status == "allowed" and fw.sent == [7, 7]


async def test_a_repeated_call_reuses_the_ids_of_its_pending_call() -> None:
    """The approval is bound to the value ids of the call: a field argument is derived once, a
    repeat takes the id the pending call holds and derives nothing."""
    from warden_api.executor import Executor

    derived: list[str] = []

    class Fw(CountingFW):
        async def derive(self, *a: Any, **k: Any) -> str:
            derived.append("d")
            return "v_new"

        async def value_meta(self, value_id: str, *a: Any, **k: Any) -> Any:
            return SimpleNamespace(value_type="text")

    class Content:
        async def read(self, vid: str, *a: Any, **k: Any) -> str:
            return '{"to": "a@b.co"}' if vid == "v_src" else "a@b.co"

    none = cast(Any, None)
    ex = Executor(Fw(none), cast(Any, Content()), none, none, lambda _r: "cap", "run_1", attempt=2)
    val = {"ref": "$m", "field": "to"}
    first, _ = await ex._resolve_arg(val, {"m": "v_src"})
    again, _ = await ex._resolve_arg(val, {"m": "v_src"}, "v_old")
    assert (first, again) == ({"ref": "v_new"}, {"ref": "v_old"}) and len(derived) == 1


async def test_a_run_started_before_the_stop_goes_on_with_its_recorded_query() -> None:
    from warden_api.graph import _start_or_continue

    class Pool:
        async def fetchval(self, sql: str, *a: Any) -> Any:
            return "v_q"

    class Fw:
        async def start_run(self, *a: Any) -> Any:
            raise WardenError("RUN_ALREADY_STARTED", "x", 409)

        async def reissue_capability(self, *a: Any) -> str:
            return "cap2"

    deps: Any = SimpleNamespace(firewall=Fw(), pool=Pool())
    s: Any = {"run_id": "r", "agent_id": "a", "user_id": "u", "query": "q"}
    rs = await _start_or_continue(deps, s)
    assert (rs.capability, rs.query_value_id) == ("cap2", "v_q")


async def test_empty_inputs_make_no_model_call_and_a_failed_program_ends_the_run() -> None:
    from warden_api.executor import Executor

    texts = {"v_empty": "[]", "v_full": '[{"a": 1}]', "v_py": '{"exit_code": 2, "stdout": ""}'}

    class Content:
        async def read(self, vid: str, *a: Any, **k: Any) -> str:
            return texts[vid]

    none = cast(Any, None)
    ex = Executor(none, cast(Any, Content()), none, none, lambda _r: "c", "r1")
    assert await ex._all_empty(["v_empty", "v_empty"])
    assert not await ex._all_empty(["v_empty", "v_full"]) and not await ex._all_empty([])
    assert await ex._python_failed("v_py") and not await ex._python_failed("v_full")


async def test_an_id_with_path_tricks_builds_no_request() -> None:
    import httpx
    from warden_api.content import ContentClient

    def boom(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"a request went out: {request.url}")

    t = httpx.MockTransport(boom)
    fw, content = FirewallClient("http://fw", "s", transport=t), ContentClient("http://fw", "s")
    content._transport = t
    for bad in ("../runs/run_other/steps/3/outcome#", "a/b", "v_x?y=1", "", "a" * 101, "v%2f"):
        with pytest.raises(WardenError) as e:
            await fw.value_meta(bad)
        assert e.value.code == "BAD_REQUEST"
        for call in (
            fw.call_outcome(bad, 1),
            fw.end_run(bad),
            fw.reissue_capability(bad, "a", "u"),
            content.read(bad, "view", viewer="u"),
        ):
            with pytest.raises(WardenError):
                await call
        if len(bad) <= 100:  # a caller's quoted id: a `/`, `?`, `#` or `%` stays inside it
            with pytest.raises(WardenError):
                await fw.approvals_call("GET", f"/v1/approvals/{quote(bad, safe='')}", "p")


async def test_an_extract_over_nothing_fits_its_schema_and_never_feeds_a_call() -> None:
    from warden_api.executor import NOTHING_FOUND, Executor, RunStop, _nothing_found

    schema = {
        "type": "object",
        "properties": {"answer": {"type": "string"}, "items": {"type": "array"}},
        "required": ["answer"],
        "additionalProperties": False,
    }
    assert json.loads(cast(str, _nothing_found(schema))) == {"answer": NOTHING_FOUND, "items": []}
    free = json.loads(cast(str, _nothing_found(schema, ["calendar.list_events"])))["answer"]
    assert NOTHING_FOUND in free and "no events" in free  # still caught by the guard below
    assert _nothing_found({"type": "object", "properties": {"n": {"type": "number"}}}) is None
    assert _nothing_found({"type": "object", "properties": {"k": {"enum": ["a"]}}}) is None

    class Content:
        async def read(self, vid: str, *a: Any, **k: Any) -> str:
            return json.dumps(found[0] if vid == "v_p" else {"answer": found[0]})

    found = [""]

    class Fw(CountingFW):
        async def derive(self, *a: Any, **k: Any) -> str:
            return "v_p"

        async def value_meta(self, value_id: str, *a: Any, **k: Any) -> Any:
            return SimpleNamespace(value_type="json")

    none = cast(Any, None)
    tool = SimpleNamespace(
        input_schema={"type": "object"}, risk="high", name="mail.send", sinks=[], reads=[]
    )
    ex = Executor(
        Fw(none), cast(Any, Content()), none, cast(Any, {"mail.send": tool}), lambda _r: "c", "r1"
    )
    step = {"tool": "mail.send", "args": {"body": {"ref": "$e", "field": "answer"}}, "out": "m"}
    state = {"run_id": "r1", "step_no": 1, "executed": 0}
    for found[0] in ("", NOTHING_FOUND):  # neither is ever an argument of a call
        with pytest.raises(RunStop) as e:
            await ex._call(step, [], {"e": "v_e"}, state, None)
        assert e.value.code == "NOTHING_FOUND"

    # the reader is told which results go into a call (it reads those once more when empty)
    ex._plan = {"steps": [{"op": "for_each", "body": [step]}, {"op": "answer", "parts": []}]}
    assert ex._feeds_call("e") and not ex._feeds_call("m")


async def test_a_web_run_is_never_resumed_in_process_by_the_service() -> None:
    pend = ToolCallResult("pending_approval", approval_id="ap_1")
    g, deps, fw, _, _, _ = make([pending_plan()], [pend, allowed("v9")])
    await run_graph(g, deps, inputs())
    deps.broker_only = True  # the service: the broker is not ready yet, no launch function
    with pytest.raises(WardenError) as e:
        await resume_graph(g, deps, "run_1", "ap_1", "approved")
    assert e.value.code == "SERVICE_STARTING" and len(fw.calls) == 1  # nothing ran, nothing changed


async def test_a_revoked_token_is_renewed_once_and_a_real_stop_still_blocks() -> None:
    """CAPABILITY_REVOKED with a stored token (another reissue replaced it): one new one. A stop the
    firewall means (it refuses the reissue) stays the block it was."""
    revoked = ToolCallResult("blocked", code="CAPABILITY_REVOKED", safe_message="revoked")
    plan = {"steps": [search("r1"), answer({"ref": "$r1"})]}

    g, deps, fw, *_ = make([plan], [revoked, allowed("v1")], {"v1": "hello"})
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "completed" and len(fw.reissued) == 1 and len(fw.calls) == 2

    g, deps, fw, *_ = make([plan], [revoked], {})
    fw.reissue_error = WardenError("AGENT_SUSPENDED", "suspended", 403)
    out = await run_graph(g, deps, inputs())
    assert out["error_code"] == "CAPABILITY_REVOKED" and len(fw.calls) == 1 and fw.ended == 1


async def test_a_copy_that_comes_second_never_ends_the_resumed_run() -> None:
    """Two copies watch one approval. The first has set the run running, its step is not there yet:
    the firewall refuses a reissue at that moment. The second must leave the run alone."""
    pend = ToolCallResult("pending_approval", approval_id="ap_1")
    g, deps, fw, pool, _, _ = make([pending_plan()], [pend])
    await run_graph(g, deps, inputs())
    deps.capabilities = MemoryCapabilities()  # the token expired while the run waited
    fw.reissue_error = WardenError("RUN_NOT_RUNNING", "no live step", 409)
    pool.status["run_1"] = "running"

    async def busy(_run_id: str) -> None:
        raise WardenError("RUN_BUSY", "the run is already being executed", 409)

    with pytest.raises(WardenError) as e:
        await resume_graph(g, deps, "run_1", "ap_1", "approved", launch=busy)
    assert e.value.code == "RUN_BUSY" and pool.status["run_1"] == "running" and fw.ended == 0
