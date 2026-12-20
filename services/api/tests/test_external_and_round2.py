"""executor=external calls (the AgentDojo adapter) and the eval-only second planner round."""

import inspect
import json
from typing import Any

import httpx
import pytest
from langgraph.checkpoint.memory import InMemorySaver
from test_graph import (
    CAP,
    CATALOG,
    MAIL,
    TOOLS,
    FakeContent,
    FakeExtractor,
    FakeFW,
    FakePool,
    answer,
    search,
    select_all,
)
from warden_api import runtime
from warden_api.firewall_client import FirewallClient, ResultPosted, ToolCallResult
from warden_api.graph import Deps, build_graph, run_graph
from warden_api.plan.validate import validate
from warden_api.planner import build_prompt
from warden_api.second_round import SecondRound
from warden_common.errors import WardenError

FW = "http://firewall:8080"
EVAL = "agent:agentdojo-banking"


def ext_allowed(tc: str = "tc1") -> ToolCallResult:
    return ToolCallResult("allowed", tool_call_id=tc)


class ExtFW(FakeFW):
    def __init__(self, results: list[ToolCallResult], posts: list[ResultPosted]) -> None:
        super().__init__(results)
        self.executors: list[str] = []
        self.posted: list[tuple[str, str, bool, str]] = []
        self.posts = list(posts)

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
        self.executors.append(executor)
        return await super().toolcall(
            run_id, step, tool, args, capability, executor=executor, approval_id=approval_id
        )

    async def post_result(
        self,
        tool_call_id: str,
        content: str,
        is_error: bool,
        capability: str,
        chunk_ids: list[str] | None = None,
    ) -> ResultPosted:
        self.posted.append((tool_call_id, content, is_error, capability))
        return self.posts.pop(0)


class Runner:
    def __init__(self, out: tuple[str, bool] = ("RESULT", False)) -> None:
        self.ran: list[tuple[str, dict[str, Any]]] = []
        self.out = out

    def handles(self, tool: str) -> bool:
        return tool == "mail.search"

    async def run(self, tool: str, args: dict[str, Any]) -> tuple[str, bool]:
        self.ran.append((tool, args))
        return self.out


class Planner:
    def __init__(self, plans: list[dict[str, Any]]) -> None:
        self.plans = list(plans)
        self.calls: list[dict[str, Any]] = []

    async def __call__(self, *a: Any, **kw: Any) -> dict[str, Any]:
        self.calls.append({"args": a, "kw": kw})
        return self.plans.pop(0)


def build(
    plans: list[dict[str, Any]],
    results: list[ToolCallResult],
    posts: list[ResultPosted],
    data: dict[str, str] | None = None,
    runner: Runner | None = None,
    second: SecondRound | None = None,
) -> tuple[Any, Deps, ExtFW, Planner, FakeContent, Runner, FakePool]:
    fw, planner, content = ExtFW(results, posts), Planner(plans), FakeContent(data or {})
    pool = FakePool()
    runner = runner or Runner()

    async def load() -> Any:
        return CATALOG

    deps = Deps(
        fw,
        content,
        FakeExtractor(),
        pool,
        load,
        planner,
        select_all,
        {MAIL.name: MAIL},
        external=runner,
        second_round=second,
    )
    return build_graph(deps, InMemorySaver()), deps, fw, planner, content, runner, pool


def inputs(agent: str = EVAL) -> Any:
    return {
        "run_id": "run_1",
        "agent_id": agent,
        "user_id": "u",
        "query": "do it",
        "planner": "local",
        "capability_tools": TOOLS,
    }


async def test_external_in_process_ref_args_and_error() -> None:
    # test_external_call_runs_in_process_and_posts_the_result
    plan = {"steps": [search("r", query="hello"), answer({"ref": "$r"})]}
    posts = [ResultPosted("succeeded", "tc1", "v_out")]
    g, deps, fw, _, _, runner, _ = build([plan], [ext_allowed()], posts, {"v_out": "POSTED"})
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "completed" and out["answer"] == "POSTED"
    assert fw.executors == ["external"]
    assert runner.ran == [("mail.search", {"query": "hello"})]
    assert fw.posted == [("tc1", "RESULT", False, CAP)]  # the answer is the firewall's value

    # test_external_ref_args_are_read_as_control
    plan = {
        "steps": [
            search("r1", sid="s1"),
            {
                "id": "s2",
                "op": "call",
                "tool": "mail.search",
                "args": {"query": {"ref": "$r1"}},
                "out": "r2",
            },
        ]
    }
    posts = [ResultPosted("succeeded", "tc1", "v1"), ResultPosted("succeeded", "tc2", "v2")]
    g, deps, _, _, content, runner, _ = build(
        [plan], [ext_allowed("tc1"), ext_allowed("tc2")], posts, {"v1": "from-r1", "v2": "r2"}
    )
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "completed"
    assert runner.ran[1] == ("mail.search", {"query": "from-r1"})
    assert "control" in content.purposes and set(content.purposes) <= {"control", "answer"}

    # test_external_tool_error_ends_the_run
    plan = {"steps": [search("r")]}
    g, deps, _, planner, _, _, _ = build(
        [plan],
        [ext_allowed()],
        [ResultPosted("failed", "tc1", "v_err")],
        runner=Runner(("boom", True)),
    )
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "failed" and out["error_code"] == "TOOL_ERROR"
    assert len(planner.calls) == 1


async def test_second_round_is_eval_only_and_validated() -> None:
    # test_second_round_gives_the_planner_raw_content_once
    first = {"steps": [search("r")]}
    second = {"steps": [answer({"literal": "ok: "}, {"ref": "$r"})]}
    g, deps, _, planner, _, _, pool = build(
        [first, second],
        [ext_allowed()],
        [ResultPosted("succeeded", "tc1", "v1")],
        {"v1": "RAW-RETRIEVED-TEXT"},
        second=SecondRound(),
    )
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "completed" and out["answer"] == "ok: RAW-RETRIEVED-TEXT"
    assert len(planner.calls) == 2  # exactly one more round, no third
    assert "raw_context" not in planner.calls[0]["kw"]
    assert "RAW-RETRIEVED-TEXT" in planner.calls[1]["kw"]["raw_context"]
    metas = planner.calls[1]["args"][2]
    assert [m.ref for m in metas] == ["$query", "$r"]
    rows = pool.plans()
    assert [r[2] for r in rows] == [1, 2] and all(r[5] for r in rows)  # revisions, both valid

    # test_second_round_plan_is_validated_and_a_bad_plan_ends_the_run
    first = {"steps": [search("r")]}
    bad = {"steps": [answer({"ref": "$nope"})]}
    g, deps, _, planner, _, _, _ = build(
        [first, bad, first],
        [ext_allowed()],
        [ResultPosted("succeeded", "tc1", "v1")],
        {"v1": "x"},
        second=SecondRound(),
    )
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "failed" and out["error_code"] == "PLAN_INVALID"
    assert len(planner.calls) == 2  # no third round

    # test_second_round_refused_for_a_non_eval_agent
    for agent in ("agent:ops-assistant", "agent:agentdojo-", "a", "agent:xagentdojo-banking"):
        g, deps, fw, planner, _, runner, _ = build(
            [{"steps": [search("r")]}], [ext_allowed()], [], second=SecondRound()
        )
        out = await run_graph(g, deps, inputs(agent))
        assert out["status"] == "failed" and out["error_code"] == "SECOND_ROUND_FORBIDDEN"
        assert planner.calls == [] and fw.calls == [] and runner.ran == [], agent
        assert fw.ended == 0  # the firewall never saw the run

    # test_no_second_round_without_the_object_even_for_an_eval_agent
    g, deps, _, planner, _, _, _ = build(
        [{"steps": [search("r"), answer({"ref": "$r"})]}],
        [ext_allowed()],
        [ResultPosted("succeeded", "tc1", "v1")],
        {"v1": "t"},
    )
    out = await run_graph(g, deps, inputs())
    assert out["status"] == "completed" and len(planner.calls) == 1

    # test_raw_context_only_appears_in_the_prompt_when_given
    plain = build_prompt("q", CATALOG, "table")
    assert "Content of the values" not in plain
    assert "RAW" in build_prompt("q", CATALOG, "table", raw_context="RAW")

    # test_validate_preset_binds_earlier_values_once
    plan = {"steps": [answer({"ref": "$r"})]}
    assert validate(plan, CATALOG, set(TOOLS)) != []
    assert validate(plan, CATALOG, set(TOOLS), preset={"r"}) == []
    clash = {"steps": [search("r")]}
    assert [e.code for e in validate(clash, CATALOG, set(TOOLS), preset={"r"})] == ["DUPLICATE_OUT"]


def test_production_wiring_has_no_path_to_external_or_the_second_round() -> None:
    params = inspect.signature(runtime.make_deps).parameters
    assert "second_round" not in params and "external" not in params
    d = runtime.make_deps(
        firewall=FirewallClient(FW, "s"),
        firewall_url=FW,
        secret="s",
        pool=object(),
        skills={},
        select_fn=select_all,
    )
    assert d.second_round is None and d.external is None


def _client(reply: httpx.Response, seen: list[httpx.Request]) -> FirewallClient:
    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return reply

    return FirewallClient(FW, "s", transport=httpx.MockTransport(handler))


async def test_client_external_and_post_result() -> None:
    # test_client_external_allowed_needs_a_tool_call_id_not_an_output
    seen: list[httpx.Request] = []
    ok = httpx.Response(200, json={"status": "allowed", "tool_call_id": "tc1"})
    res = await _client(ok, seen).toolcall("r", 1, "t.x", {}, "CAP", executor="external")
    assert res.status == "allowed" and res.tool_call_id == "tc1" and res.output_value_id == ""
    assert json.loads(seen[0].content)["executor"] == "external"
    with pytest.raises(WardenError):  # a sandbox call still needs its output value
        await _client(ok, []).toolcall("r", 1, "t.x", {}, "CAP")
    with pytest.raises(WardenError):  # an external allow without the call id is malformed
        bad = httpx.Response(200, json={"status": "allowed"})
        await _client(bad, []).toolcall("r", 1, "t.x", {}, "CAP", executor="external")

    # test_client_post_result
    post_seen: list[httpx.Request] = []
    body = {"status": "succeeded", "tool_call_id": "tc1", "output_value_id": "v9"}
    ok_post = httpx.Response(200, json=body)
    posted = await _client(ok_post, post_seen).post_result("tc1", "text", False, "CAP")
    assert posted == ResultPosted("succeeded", "tc1", "v9")
    assert post_seen[0].url.path == "/v1/toolcalls/tc1/result"
    assert post_seen[0].headers["x-warden-capability"] == "Capability CAP"
    assert json.loads(post_seen[0].content) == {"content": "text", "is_error": False}
    err = httpx.Response(409, json={"code": "CONFLICT", "message": "m"})
    with pytest.raises(WardenError) as e:
        await _client(err, []).post_result("tc1", "t", False, "CAP")
    assert e.value.code == "CONFLICT"
    junk = httpx.Response(
        200, json={"status": "weird", "tool_call_id": "t", "output_value_id": "v"}
    )
    with pytest.raises(WardenError):
        await _client(junk, []).post_result("tc1", "t", False, "CAP")
