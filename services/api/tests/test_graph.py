import json
from typing import Any

import pytest
from langgraph.checkpoint.memory import InMemorySaver
from warden_api.catalog import catalog_from_rows
from warden_api.content import ContentClient
from warden_api.extractor import ExtractionFailed, Extractor
from warden_api.firewall_client import FirewallClient, RunStart, ToolCallResult, ValueMeta
from warden_api.graph import Deps, build_graph, resume_graph, run_graph
from warden_api.planner import Blocked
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
        self.start_error = start_error

    async def start_run(self, run_id: str, agent_id: str, user_id: str, query: str) -> RunStart:
        if self.start_error:
            raise self.start_error
        return RunStart(CAP, "v_query")

    async def end_run(self, run_id: str) -> None:
        self.ended += 1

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

    async def read(self, value_id: str, purpose: str) -> str:
        self.purposes.append(purpose)
        return self.data[value_id]


class FakeExtractor(Extractor):
    def __init__(self, vid: str = "v_ext", error: ExtractionFailed | None = None) -> None:
        self.vid, self.error = vid, error

    async def extract(
        self, run_id: str, parents: list[str], schema: dict[str, Any], instruction: str
    ) -> str:
        if self.error:
            raise self.error
        return self.vid


class FakePool:
    def __init__(self) -> None:
        self.sql: list[tuple[str, tuple[Any, ...]]] = []

    async def execute(self, query: str, *args: Any) -> None:
        self.sql.append((query, args))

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
        feedback: Any,
        planner: str,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        self.seen.append({"tools": sorted(catalog.tools), "metas": metas, "feedback": feedback})
        return self.plans.pop(0)


def make(
    plans: list[dict[str, Any]],
    results: list[ToolCallResult],
    data: dict[str, str] | None = None,
    extractor: FakeExtractor | None = None,
    start_error: WardenError | None = None,
) -> tuple[Any, Deps, FakeFW, FakePool, Scripted, FakeContent]:
    fw, pool, planner = FakeFW(results, start_error), FakePool(), Scripted(plans)
    content = FakeContent(data or {})

    async def load() -> Any:
        return CATALOG

    deps = Deps(fw, content, extractor or FakeExtractor(), pool, load, planner)
    return build_graph(deps, InMemorySaver()), deps, fw, pool, planner, content


def inputs(run_id: str = "run_1") -> Any:
    return {
        "run_id": run_id,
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


async def test_happy_path_two_calls_and_answer() -> None:
    plan = {
        "steps": [
            search("r1", sid="s1"),
            search("r2", sid="s2"),
            answer({"literal": "Found: "}, {"ref": "$r2"}),
        ]
    }
    g, deps, fw, pool, _, content = make([plan], [allowed("v1"), allowed("v2")], {"v2": "hello"})
    out = await run_graph(g, inputs())
    assert out["status"] == "completed" and out["answer"] == "Found: hello"
    assert [p["from_retrieved_content"] for p in out["parts"]] == [False, True]
    assert [c["step"] for c in fw.calls] == [1, 2]
    assert fw.ended == 1 and CAP not in deps.capabilities.values()
    assert pool.plans()[0][5] is True and pool.final()[1] == "completed"
    assert set(content.purposes) == {"answer"}


async def test_capability_never_in_checkpoint_or_summary() -> None:
    g, _, _, _, _, _ = make([{"steps": [search()]}], [allowed("v1")])
    out = await run_graph(g, inputs())
    assert CAP not in json.dumps(out)
    snap = await g.aget_state({"configurable": {"thread_id": "run_1"}})
    assert CAP not in json.dumps(snap.values, default=str)


async def test_planner_sees_narrowed_catalog_and_query_meta() -> None:
    g, _, _, _, planner, _ = make([{"steps": [search()]}], [allowed("v1")])
    await run_graph(g, inputs())
    assert planner.seen[0]["tools"] == TOOLS  # admin.nuke is outside the capability
    assert planner.seen[0]["metas"][0].ref == "$query"


async def test_block_replans_with_only_code_and_safe_message() -> None:
    g, _, fw, _, planner, _ = make(
        [{"steps": [search()]}, {"steps": [search(query="y")]}], [blocked(), allowed("v1")]
    )
    out = await run_graph(g, inputs())
    assert out["status"] == "completed"
    assert planner.seen[1]["feedback"] == [Blocked("SINK_INTEGRITY", "msg for SINK_INTEGRITY")]
    assert len(fw.calls) == 2


async def test_three_blocks_halt() -> None:
    plans = [{"steps": [search()]} for _ in range(3)]
    g, _, fw, pool, _, _ = make(plans, [blocked("A"), blocked("B"), blocked("C")])
    out = await run_graph(g, inputs())
    assert out["status"] == "halted" and out["error_code"] == "C"
    assert len(fw.calls) == 3 and pool.final()[1] == "halted"


@pytest.mark.parametrize("code", ["RUN_HALTED", "RUN_ENDED", "BUNDLE_CHANGED"])
async def test_stop_codes_end_the_run(code: str) -> None:
    g, _, fw, _, planner, _ = make([{"steps": [search()]}], [blocked(code)])
    out = await run_graph(g, inputs())
    assert out["status"] == "halted" and len(planner.seen) == 1 and len(fw.calls) == 1


def pending_plan() -> dict[str, Any]:
    return {
        "steps": [
            {
                "id": "s1",
                "op": "call",
                "tool": "mail.send",
                "args": {"to": {"literal": "a@b.co"}},
                "out": "m",
            }
        ]
    }


async def test_pending_approval_interrupts_then_resubmits_with_approval_id() -> None:
    pend = ToolCallResult("pending_approval", approval_id="ap_1")
    g, deps, fw, pool, _, _ = make([pending_plan()], [pend, allowed("v9")])
    out = await run_graph(g, inputs())
    assert out["status"] == "waiting_approval" and out["approval_id"] == "ap_1"
    assert any("waiting_approval" in a for _, a in pool.sql)
    out = await resume_graph(g, deps, "run_1", "approved")
    assert out["status"] == "completed"
    assert [c["approval_id"] for c in fw.calls] == [None, "ap_1"]
    assert fw.calls[0]["step"] == fw.calls[1]["step"]


async def test_rejected_approval_replans() -> None:
    pend = ToolCallResult("pending_approval", approval_id="ap_1")
    g, deps, _, _, planner, _ = make(
        [pending_plan(), {"steps": [search()]}], [pend, blocked("APPROVAL_REJECTED"), allowed("v1")]
    )
    await run_graph(g, inputs())
    out = await resume_graph(g, deps, "run_1", "rejected")
    assert out["status"] == "completed"
    assert planner.seen[1]["feedback"][0].code == "APPROVAL_REJECTED"


async def test_resume_without_capability_fails_closed() -> None:
    pend = ToolCallResult("pending_approval", approval_id="ap_1")
    g, deps, _, pool, _, _ = make([pending_plan()], [pend])
    await run_graph(g, inputs())
    deps.capabilities.clear()  # as after a restart
    with pytest.raises(WardenError) as e:
        await resume_graph(g, deps, "run_1", "approved")
    assert e.value.code == "RUN_NOT_RESUMABLE"
    assert any("RUN_NOT_RESUMABLE" in q for q, _ in pool.sql)


async def test_invalid_plan_never_reaches_firewall() -> None:
    bad = {"steps": [{"id": "s1", "op": "call", "tool": "admin.nuke", "args": {}, "out": "x"}]}
    g, _, fw, pool, _, _ = make([bad], [])
    out = await run_graph(g, inputs())
    assert out["status"] == "failed" and out["error_code"] == "PLAN_INVALID"
    assert fw.calls == [] and pool.plans()[0][5] is False


async def test_firewall_unreachable_fails_run() -> None:
    err = WardenError("FIREWALL_UNAVAILABLE", "firewall unreachable", 503)
    g, _, fw, pool, planner, _ = make([], [], start_error=err)
    out = await run_graph(g, inputs())
    assert out["status"] == "failed" and out["error_code"] == "FIREWALL_UNAVAILABLE"
    assert pool.final()[2] == "FIREWALL_UNAVAILABLE" and fw.ended == 0 and not planner.seen


async def test_firewall_unreachable_mid_run_fails() -> None:
    class Down(FakeFW):
        async def toolcall(self, *a: Any, **k: Any) -> ToolCallResult:
            raise WardenError("FIREWALL_UNAVAILABLE", "firewall unreachable", 503)

    g, deps, *_ = make([{"steps": [search()]}], [])
    deps.firewall = Down([])
    out = await run_graph(g, inputs())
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
        ]
    }


async def test_for_each_over_max_fails_closed_without_partial_run() -> None:
    g, _, fw, _, _, _ = make([foreach_plan(2)], [allowed("v1")], {"v_ext": '["a","b","c"]'})
    out = await run_graph(g, inputs())
    assert out["error_code"] == "FOR_EACH_OVER_MAX" and out["status"] == "failed"
    assert len(fw.calls) == 1  # only the first search; the loop body never ran


async def test_for_each_runs_each_item_with_derived_values() -> None:
    g, _, fw, _, _, _ = make(
        [foreach_plan(3)],
        [allowed("v1"), allowed("o1"), allowed("o2")],
        {"v_ext": '["a","b"]', "v_derived1": "a", "v_derived2": "b"},
    )
    out = await run_graph(g, inputs())
    assert out["status"] == "completed" and len(fw.calls) == 3
    assert fw.calls[1]["args"]["query"] == {"ref": "v_derived1"}
    assert fw.derived[0][3] == "composed"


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
                    "yes": [answer({"literal": "Y"})],
                    "no": [{**answer({"literal": "N"}), "id": "a2"}],
                },
            },
        ]
    }


async def test_if_enum_picks_case_and_fails_closed_without_match() -> None:
    g, *_ = make([if_plan()], [allowed("v1")], {"v_ext": '"yes"'})
    assert (await run_graph(g, inputs()))["answer"] == "Y"
    g, *_ = make([if_plan()], [allowed("v1")], {"v_ext": '"maybe"'})
    out = await run_graph(g, inputs("run_2"))
    assert out["status"] == "failed" and out["error_code"] == "IF_ENUM_NO_CASE"


async def test_resolved_ref_validated_against_pinned_schema_at_call_time() -> None:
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
    g, _, fw, _, _, _ = make([plan], [allowed("v1")], {"v1": "not an email"})
    out = await run_graph(g, inputs())
    assert out["error_code"] == "ARGS_INVALID_AT_CALL" and len(fw.calls) == 1


async def test_ref_looking_literal_is_data() -> None:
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
    g, _, fw, _, _, _ = make([plan], [allowed("v1")])
    await run_graph(g, inputs())
    assert fw.calls[0]["args"]["body"] == {"literal": lit}


async def test_extraction_failure_text_never_reaches_planner() -> None:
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
    g, _, _, _, planner, _ = make(
        [plan, {"steps": [search()]}],
        [allowed("v1"), allowed("v2")],
        extractor=FakeExtractor(error=leak),
    )
    await run_graph(g, inputs())
    fb = planner.seen[1]["feedback"]
    assert fb[0].code == "LLM_CONFIDENTIALITY_EXCEEDED" and "SECRET" not in fb[0].safe_message

    g, _, _, pool, _, _ = make(
        [plan],
        [allowed("v1")],
        extractor=FakeExtractor(error=ExtractionFailed("SECRET document text")),
    )
    out = await run_graph(g, inputs("run_3"))
    assert out["error_code"] == "EXTRACTION_FAILED" and "SECRET" not in json.dumps(pool.sql)


async def test_planner_failure_fails_run() -> None:
    g, deps, _, _, _, _ = make([], [])

    async def boom(*a: Any, **k: Any) -> dict[str, Any]:
        raise WardenError("PLANNER_FAILED", "planner did not return a JSON plan", 502)

    deps.plan_fn = boom
    out = await run_graph(g, inputs())
    assert out["status"] == "failed" and out["error_code"] == "PLANNER_FAILED"
