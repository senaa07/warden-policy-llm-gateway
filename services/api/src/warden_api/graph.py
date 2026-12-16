"""The Warden run graph (design 7.1):

start -> plan -> validate_plan -> execute_step -(approve)-> execute_step ... -> finalize,
with `replan` (back to plan) on a blocked step, at most MAX_REPLANS times.

State is plain JSON and is checkpointed (Postgres in production). It holds handles and metadata
only: never the capability and never rendered value content (the answer is a list of descriptors,
rendered at response time). The capability lives in `Deps.capabilities`, in this process only, so
the api must run as ONE worker (services/api/Dockerfile does) and a run cannot be resumed after a
restart: it fails closed with RUN_NOT_RESUMABLE. Failures end the run with a stable code, never
with exception text.
"""

import asyncio
import functools
import json
import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Hashable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, TypedDict

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.errors import GraphBubbleUp
from langgraph.graph import END, StateGraph
from langgraph.types import Command, interrupt
from warden_common.errors import WardenError

from warden_api.content import ContentClient
from warden_api.executor import Executor, RunStop, initial_tasks, render_answer
from warden_api.extractor import Extractor
from warden_api.firewall_client import FirewallClient, ValueMeta
from warden_api.plan.validate import Catalog, validate
from warden_api.planner import PLANNERS, Blocked

log = logging.getLogger(__name__)
MAX_REPLANS = 2  # design 7.1: the 3rd denial halts the run
QUERY_REF = "$query"


class Pool(Protocol):
    async def execute(self, query: str, *args: Any) -> Any: ...
    async def fetchval(self, query: str, *args: Any) -> Any: ...


PlanFn = Callable[..., Awaitable[dict[str, Any]]]


@dataclass
class Deps:
    firewall: FirewallClient
    content: ContentClient
    extractor: Extractor
    pool: Pool
    load_catalog: Callable[[], Awaitable[Catalog]]
    plan_fn: PlanFn
    capabilities: dict[str, str] = field(default_factory=dict, repr=False)  # run_id -> token
    locks: dict[str, asyncio.Lock] = field(default_factory=dict, repr=False)  # per-run resume
    rendered: dict[str, list[dict[str, Any]]] = field(default_factory=dict, repr=False)


class RunState(TypedDict, total=False):
    run_id: str
    agent_id: str
    user_id: str
    query: str
    planner: str
    capability_tools: list[str]
    query_value_id: str
    started: bool
    route: str
    status: str  # completed | failed | halted
    error_code: str
    plan: dict[str, Any]
    revision: int
    replans: int
    feedback: list[dict[str, str]]
    todo: list[dict[str, Any]]
    env: dict[str, str]
    produced: list[dict[str, Any]]
    step_no: int
    executed: int
    answer: list[dict[str, Any]]  # descriptors (literal | ref, field), never content
    pending_args: dict[str, Any] | None
    approval_id: str
    resubmit: bool


def _narrow(catalog: Catalog, tools: Sequence[str]) -> Catalog:
    allowed = set(tools)
    return Catalog({n: t for n, t in catalog.tools.items() if n in allowed})


def _fail(code: str, status: Literal["failed", "halted"] = "failed") -> dict[str, Any]:
    return {"route": "finalize", "status": status, "error_code": code}


class Node(Protocol):
    def __call__(self, state: RunState) -> Awaitable[dict[str, Any]]: ...


def _guard(name: str, fn: Node) -> Node:
    """Last resort: an unexpected exception ends the run through finalize (failed, firewall run
    ended, capability dropped). Only the exception class is logged: its text may hold content."""

    @functools.wraps(fn)
    async def inner(state: RunState) -> dict[str, Any]:
        try:
            return await fn(state)
        except GraphBubbleUp:  # interrupt / control flow, not an error
            raise
        except Exception as e:  # noqa: BLE001 - fail closed through finalize
            log.error("node %s failed unexpectedly: %s", name, type(e).__name__)
            return _fail("INTERNAL_ERROR")

    return inner


def build_graph(deps: Deps, checkpointer: BaseCheckpointSaver[Any]) -> Any:
    async def start(state: RunState) -> dict[str, Any]:
        s = state
        try:
            rs = await deps.firewall.start_run(s["run_id"], s["agent_id"], s["user_id"], s["query"])
        except WardenError as e:
            return _fail(e.code)
        deps.capabilities[s["run_id"]] = rs.capability
        return {
            "started": True,
            "query_value_id": rs.query_value_id,
            "route": "plan",
            "revision": 0,
            "replans": 0,
            "feedback": [],
            "produced": [],
            "env": {},
            "todo": [],
            "step_no": 1,
            "executed": 0,
            "answer": [],
            "pending_args": None,
            "approval_id": "",
            "resubmit": False,
        }

    async def plan(state: RunState) -> dict[str, Any]:
        s = state
        try:
            catalog = _narrow(await deps.load_catalog(), s["capability_tools"])
            metas: list[ValueMeta] = [
                await deps.firewall.value_meta(s["query_value_id"], ref=QUERY_REF)
            ]
            for p in s["produced"]:
                metas.append(await deps.firewall.value_meta(p["id"], f"${p['name']}", p["source"]))
            feedback = [Blocked(f["code"], f["safe_message"]) for f in s["feedback"]]
            out = await deps.plan_fn(
                s["query"], catalog, metas, feedback, s["planner"], run_id=s["run_id"]
            )
        except WardenError as e:
            return _fail(e.code)
        return {"plan": out, "revision": s["revision"] + 1, "route": "validate_plan"}

    async def validate_plan(state: RunState) -> dict[str, Any]:
        s = state
        catalog = _narrow(await deps.load_catalog(), s["capability_tools"])
        errors = validate(s["plan"], catalog, set(s["capability_tools"]))
        errs = [{"code": e.code, "path": e.path, "message": e.message} for e in errors]
        try:
            await deps.pool.execute(
                "INSERT INTO plans (id, run_id, revision, plan_json, planner_model, valid,"
                " validation_errors) VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7::jsonb)",
                f"plan_{s['run_id']}_{s['revision']}",
                s["run_id"],
                s["revision"],
                json.dumps(s["plan"]),
                PLANNERS[s["planner"]][0],
                not errors,
                json.dumps(errs),
            )
        except Exception as e:  # noqa: BLE001 - never run an unrecorded plan
            log.error("plan %s not recorded: %s", s["revision"], type(e).__name__)
            return _fail("PLAN_NOT_RECORDED")
        if errors:
            return _fail("PLAN_INVALID")  # nothing was sent to the firewall
        return {
            "todo": initial_tasks(s["plan"]),
            "env": {},
            "route": "execute_step",
        }

    async def execute_step(state: RunState) -> dict[str, Any]:
        s = state
        capability = deps.capabilities.get(s["run_id"])
        if capability is None:  # e.g. the api restarted: fail closed (single-worker constraint)
            return _fail("RUN_NOT_RESUMABLE")
        catalog = _narrow(await deps.load_catalog(), s["capability_tools"])
        ex = Executor(deps.firewall, deps.content, deps.extractor, catalog, lambda _r: capability)
        resubmit = s.get("resubmit", False)
        if resubmit:
            await _set_status(deps, s["run_id"], "running")
        try:
            out = await ex.execute(
                s["plan"], dict(s), approval_id=s["approval_id"] if resubmit else None
            )
        except RunStop as e:
            return _fail(e.code, e.status)
        patch: dict[str, Any] = {**out.update, "resubmit": False}
        if out.kind == "continue":
            return {**patch, "route": "execute_step", "approval_id": ""}
        if out.kind == "done":
            return {"route": "finalize", "status": "completed"}
        if out.kind == "pending":
            await _set_status(deps, s["run_id"], "waiting_approval")
            return {**patch, "approval_id": out.approval_id, "route": "approve"}
        assert out.blocked is not None
        fb = [*s["feedback"], {"code": out.blocked.code, "safe_message": out.blocked.safe_message}]
        if s["replans"] >= MAX_REPLANS:
            return {**_fail(out.blocked.code, "halted"), "feedback": fb}
        return {
            **patch,
            "feedback": fb,
            "replans": s["replans"] + 1,
            "approval_id": "",
            "route": "plan",
        }

    async def approve(state: RunState) -> dict[str, Any]:
        s = state
        decision = interrupt({"approval_id": s["approval_id"]})
        if decision not in ("approved", "rejected"):
            return _fail("RESUME_INVALID")
        # Either way the call is resubmitted: the firewall answers allowed, or blocked
        # APPROVAL_REJECTED, and that denial is the planner feedback.
        return {"resubmit": True, "route": "execute_step"}

    async def finalize(state: RunState) -> dict[str, Any]:
        s = state
        status, code = s.get("status", "failed"), s.get("error_code", "")
        run_id = s["run_id"]
        try:
            if status == "completed" and s.get("answer"):
                try:  # content is read for the response only; it never enters graph state
                    deps.rendered[run_id] = await render_answer(deps.content, s["answer"])
                except RunStop as e:
                    status, code = "failed", e.code
                except WardenError as e:
                    status, code = "failed", e.code
            if s.get("started"):
                try:
                    await deps.firewall.end_run(run_id)
                except WardenError as e:
                    log.warning("end_run %s failed: %s", run_id, e.code)
                    if e.code != "RUN_ENDED" and status == "completed":
                        status, code = "failed", e.code
                except Exception as e:  # noqa: BLE001 - still record the run
                    log.error("end_run %s failed: %s", run_id, type(e).__name__)
                    if status == "completed":
                        status, code = "failed", "INTERNAL_ERROR"
        finally:
            deps.capabilities.pop(run_id, None)
        await deps.pool.execute(
            "UPDATE runs SET status = $2::run_status, error = $3, ended_at = now() WHERE id = $1",
            run_id,
            status,
            code or None,
        )
        if status != "completed":
            deps.rendered.pop(run_id, None)
        return {"status": status, "error_code": code, "route": "end"}

    def route(state: RunState) -> str:
        return state["route"]

    g: StateGraph[Any, Any, Any, Any] = StateGraph(RunState)
    g.add_node("start", _guard("start", start))
    g.add_node("plan", _guard("plan", plan))
    g.add_node("validate_plan", _guard("validate_plan", validate_plan))
    g.add_node("execute_step", _guard("execute_step", execute_step))
    g.add_node("approve", _guard("approve", approve))
    g.add_node("finalize", finalize)
    g.set_entry_point("start")
    targets: dict[Hashable, str] = {
        "plan": "plan",
        "validate_plan": "validate_plan",
        "execute_step": "execute_step",
        "approve": "approve",
        "finalize": "finalize",
    }
    for node in ("start", "plan", "validate_plan", "execute_step", "approve"):
        g.add_conditional_edges(node, route, targets)
    g.add_edge("finalize", END)
    return g.compile(checkpointer=checkpointer)


async def _set_status(deps: Deps, run_id: str, status: str) -> None:
    await deps.pool.execute("UPDATE runs SET status = $2::run_status WHERE id = $1", run_id, status)


def _summary(deps: Deps, result: dict[str, Any]) -> dict[str, Any]:
    pending = result.get("__interrupt__")
    status = "waiting_approval" if pending else result.get("status", "failed")
    parts = deps.rendered.pop(result["run_id"], []) if status == "completed" else []
    out: dict[str, Any] = {
        "run_id": result["run_id"],
        "status": status,
        "error_code": result.get("error_code", ""),
        "answer": "".join(p["text"] for p in parts),
        "parts": parts,  # each carries from_retrieved_content (design 7.3)
    }
    if pending:
        out["approval_id"] = result.get("approval_id", "")
    return out


def _cfg(run_id: str) -> dict[str, Any]:
    return {"configurable": {"thread_id": run_id}}


async def run_graph(graph: Any, deps: Deps, inputs: RunState) -> dict[str, Any]:
    """Start a run; returns a summary (status `waiting_approval` when paused)."""
    return _summary(deps, await graph.ainvoke(inputs, _cfg(inputs["run_id"])))


async def resume_graph(
    graph: Any,
    deps: Deps,
    run_id: str,
    approval_id: str,
    decision: Literal["approved", "rejected"],
) -> dict[str, Any]:
    """Resume a paused run (POST /v1/runs/{id}/resume, Task 5). The decision itself was recorded
    through the firewall's approval API; the call is resubmitted with its approval_id.

    Only a run paused on exactly `approval_id` can be resumed (409 otherwise, the run untouched);
    resumes of one run are serialized (per-run lock, then a waiting_approval -> running
    compare-and-set), so one approval is resubmitted at most once.
    """
    async with deps.locks.setdefault(run_id, asyncio.Lock()):
        snap = await graph.aget_state(_cfg(run_id))
        if not snap.next:
            raise WardenError("RUN_ENDED", "the run is not waiting for an approval", 409)
        waiting = [i.value for t in snap.tasks for i in t.interrupts]
        if tuple(snap.next) != ("approve",) or len(waiting) != 1:
            raise WardenError("RUN_NOT_AWAITING_APPROVAL", "the run is not awaiting approval", 409)
        if waiting[0].get("approval_id") != approval_id:
            raise WardenError("APPROVAL_MISMATCH", "the run waits on another approval", 409)
        if run_id not in deps.capabilities:  # restart: the run can never continue
            if await _cas_status(deps, run_id, "waiting_approval", "failed"):
                try:
                    await deps.firewall.end_run(run_id)
                except WardenError as e:
                    log.warning("end_run %s failed: %s", run_id, e.code)
                await deps.pool.execute(
                    "UPDATE runs SET error = 'RUN_NOT_RESUMABLE', ended_at = now() WHERE id = $1",
                    run_id,
                )
            raise WardenError("RUN_NOT_RESUMABLE", "the run's capability is lost; run failed", 409)
        if not await _cas_status(deps, run_id, "waiting_approval", "running"):
            raise WardenError("RUN_NOT_AWAITING_APPROVAL", "the run is not awaiting approval", 409)
        return _summary(deps, await graph.ainvoke(Command(resume=decision), _cfg(run_id)))


async def _cas_status(deps: Deps, run_id: str, expect: str, new: str) -> bool:
    got = await deps.pool.fetchval(
        "UPDATE runs SET status = $3::run_status WHERE id = $1 AND status = $2::run_status"
        " RETURNING id",
        run_id,
        expect,
        new,
    )
    return got is not None


@asynccontextmanager
async def postgres_checkpointer(url: str) -> AsyncIterator[AsyncPostgresSaver]:
    """Checkpointer in the `warden` database (creates its tables on first use)."""
    async with AsyncPostgresSaver.from_conn_string(url) as saver:
        await saver.setup()
        yield saver
