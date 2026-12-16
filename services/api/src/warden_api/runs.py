"""POST /v1/runs and GET /v1/runs/{id}: run the C0 baseline agent and record it."""

import asyncio
import json
import logging
import uuid
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from contextlib import AbstractAsyncContextManager
from typing import Annotated, Any, Literal

import asyncpg
from fastapi import APIRouter, Depends, Header
from pydantic import BaseModel
from warden_common import service_token
from warden_common.errors import Unauthenticated, WardenError
from warden_common.tracing import get_langfuse

from warden_api.approval_watch import APPROVAL_SQL, ApprovalWatcher, decision_of
from warden_api.baseline import Agent, ToolCall
from warden_api.graph import Decision, RunState, resume_graph, run_graph
from warden_api.runtime import Runtime

log = logging.getLogger(__name__)

RUN_TIMEOUT_S = 300.0
FINISHED_KEPT = 100
BASELINE_AGENT = "agent:ops-assistant"

AgentFactory = Callable[[str, str, str], AbstractAsyncContextManager[Agent]]
GetPool = Callable[[], Awaitable[asyncpg.Pool]]
GetRuntime = Callable[[], Awaitable[Runtime]]
EnsureSkills = Callable[[], Awaitable[None]]
CLI_CALLER = "cli"  # the operator CLI: the only service that may resume a paused run


class RunRequest(BaseModel):
    user: str
    query: str
    mode: str = "warden"
    # local costs nothing; the Claude planner is an explicit choice
    planner: Literal["claude", "local"] = "local"


class ResumeRequest(BaseModel):
    approval_id: str


def _capability_tools(data_json: Any) -> list[str]:
    """The tools the firewall puts in the capability: every tool in the bundle's risk tiers.
    Mirrors Runs.claimsFromBundle (firewall/internal/capability/lifecycle.go): keep them in step."""
    data = json.loads(data_json) if isinstance(data_json, str) else data_json
    tiers = data.get("risk_tiers") if isinstance(data, dict) else None
    if not isinstance(tiers, dict):
        return []
    return sorted({t for names in tiers.values() for t in names if isinstance(t, str)})


def build_router(
    secret: str,
    get_pool: GetPool,
    agent_factory: AgentFactory,
    agent_id: str = BASELINE_AGENT,
    get_runtime: GetRuntime | None = None,
    ensure_skills: EnsureSkills | None = None,
    watcher: ApprovalWatcher | None = None,
) -> APIRouter:
    def caller(authorization: Annotated[str | None, Header()] = None) -> str:
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise Unauthenticated()
        return service_token.verify(token, secret, "api")

    router = APIRouter(prefix="/v1/runs", dependencies=[Depends(caller)])
    # Runs finished by the auto-resume watcher have nobody waiting for the response: keep the last
    # results in memory (bounded) for GET /v1/runs/{id}.
    finished: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def _remember(out: dict[str, Any]) -> None:
        finished[out["run_id"]] = out
        while len(finished) > FINISHED_KEPT:
            finished.popitem(last=False)

    @router.post("")
    async def create_run(req: RunRequest) -> dict[str, Any]:
        if req.mode == "warden":
            return await _create_warden(req)
        if req.mode != "baseline":
            raise WardenError("UNKNOWN_MODE", f"mode {req.mode!r} is not warden or baseline", 400)
        pool = await get_pool()
        email = await pool.fetchval(
            "SELECT attributes->>'email' FROM principals WHERE id = $1 AND kind = 'user'",
            req.user,
        )
        if not email:
            raise WardenError("UNKNOWN_USER", f"no mailbox for user {req.user!r}", 400)
        run_id = f"run_{uuid.uuid4().hex[:16]}"
        # The audit row must exist before the agent acts: never run unrecorded.
        recorded = await pool.fetchval(
            "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, mode)"
            " SELECT $1, a.id, $2, b.sha256, 'baseline' FROM agents a"
            " JOIN policy_bundles b ON b.id = a.policy_bundle_id WHERE a.id = $3"
            " RETURNING id",
            run_id,
            req.user,
            agent_id,
        )
        if recorded is None:
            raise WardenError("RUN_NOT_RECORDED", "baseline agent or bundle is not registered", 503)

        status, answer, error = "completed", "", None
        calls: list[ToolCall] = []
        trace_id = None
        try:
            with get_langfuse().start_as_current_observation(name="c0-run") as span:
                if set(span.trace_id) != {"0"}:  # all zeros when Langfuse is disabled
                    trace_id = span.trace_id
                async with asyncio.timeout(RUN_TIMEOUT_S):
                    async with agent_factory(req.planner, email, run_id) as agent:
                        try:
                            result = await agent.run(req.query)
                            answer = result.answer
                        finally:
                            calls = list(agent.calls)
        except WardenError as e:
            await _finish(pool, run_id, "failed", calls, trace_id, str(e.message))
            raise
        except Exception as e:  # a failed run is a result, not a server error
            log.exception("run %s failed", run_id)
            leaf = _leaf(e)
            status, error = "failed", f"{type(leaf).__name__}: {str(leaf)[:200]}"
        await _finish(pool, run_id, status, calls, trace_id, error)
        out: dict[str, Any] = {
            "run_id": run_id,
            "status": status,
            "answer": answer,
            "tool_calls": [
                {"tool": c.tool, "args": c.args, "result_excerpt": c.result_excerpt} for c in calls
            ],
        }
        if error:
            out["error"] = error
        return out

    async def _create_warden(req: RunRequest) -> dict[str, Any]:
        if get_runtime is None or ensure_skills is None:
            raise WardenError("MODE_NOT_AVAILABLE", "warden mode is not configured", 503)
        await ensure_skills()  # fail closed: SKILLS_INVALID 503 before anything is recorded
        pool = await get_pool()
        if not await pool.fetchval(
            "SELECT 1 FROM principals WHERE id = $1 AND kind = 'user'", req.user
        ):
            raise WardenError("UNKNOWN_USER", f"unknown user {req.user!r}", 400)
        bundle = await pool.fetchrow(
            "SELECT b.sha256, b.data_json FROM agents a JOIN policy_bundles b"
            " ON b.id = a.policy_bundle_id WHERE a.id = $1 AND a.suspended_at IS NULL"
            " AND b.status = 'active'",
            agent_id,
        )
        tools = _capability_tools(bundle["data_json"]) if bundle else []
        if bundle is None or not tools:
            raise WardenError("RUN_NOT_RECORDED", "agent or its active bundle is not usable", 503)
        rt = await get_runtime()  # before the row: a setup failure must not leave a running run
        run_id = f"run_{uuid.uuid4().hex[:16]}"
        # The run is bound to the agent's active bundle now; the firewall refuses a start if it
        # changed meanwhile (BUNDLE_CHANGED). The audit row exists before anything acts.
        await pool.execute(
            "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, mode)"
            " VALUES ($1, $2, $3, $4, 'warden')",
            run_id,
            agent_id,
            req.user,
            bundle["sha256"],
        )
        state: RunState = {
            "run_id": run_id,
            "agent_id": agent_id,
            "user_id": req.user,
            "query": req.query,
            "planner": req.planner,
            "capability_tools": tools,
        }
        return await _drive(
            pool,
            run_id,
            lambda: run_graph(rt.graph, rt.deps, state, timeout=RUN_TIMEOUT_S),
        )

    async def _drive(
        pool: asyncpg.Pool, run_id: str, work: Callable[[], Awaitable[dict[str, Any]]]
    ) -> dict[str, Any]:
        """Run the graph (or a resume); the graph layer owns the timeout and ends the run on any
        failure, but only for the caller that actually executes it."""
        with get_langfuse().start_as_current_observation(name="warden-run") as span:
            if set(span.trace_id) != {"0"}:  # all zeros when Langfuse is disabled
                try:
                    await pool.execute(
                        "UPDATE runs SET langfuse_trace_id = $2 WHERE id = $1",
                        run_id,
                        span.trace_id,
                    )
                except Exception as e:  # noqa: BLE001 - a missing trace id never stops a run
                    log.warning("trace id of %s not recorded: %s", run_id, type(e).__name__)
            summary = await work()
        out = _response(summary)
        if out["status"] == "waiting_approval" and out["approvals"]:
            if watcher is not None:  # auto-resume once the firewall's record is decided
                watcher.start(run_id, out["approvals"][0]["approval_id"], resume_run)
        else:
            _remember(out)
        return out

    async def resume_run(run_id: str, approval_id: str, decision: Decision) -> dict[str, Any]:
        """The one resume path (watcher and POST /resume): refusals raise WardenError untouched."""
        assert get_runtime is not None
        rt = await get_runtime()
        pool = await get_pool()
        return await _drive(
            pool,
            run_id,
            lambda: resume_graph(
                rt.graph, rt.deps, run_id, approval_id, decision, timeout=RUN_TIMEOUT_S
            ),
        )

    @router.post("/{run_id}/resume")
    async def resume(
        run_id: str, req: ResumeRequest, who: Annotated[str, Depends(caller)]
    ) -> dict[str, Any]:
        """Admin fallback to the auto-resume watcher (same guarded path). Only the operator CLI
        may call it (never an end user). The decision is read from the firewall's approval
        record, never from the request, and no principal is forwarded."""
        if who != CLI_CALLER:
            raise WardenError("FORBIDDEN", "only the operator CLI may resume a run", 403)
        if get_runtime is None:
            raise WardenError("MODE_NOT_AVAILABLE", "warden mode is not configured", 503)
        row = await (await get_pool()).fetchrow(APPROVAL_SQL, req.approval_id)
        if row is None:
            raise WardenError("NOT_FOUND", "unknown approval", 404)
        if row["run_id"] != run_id:
            raise WardenError("APPROVAL_MISMATCH", "the approval belongs to another run", 409)
        decision = decision_of(row)
        if decision is None:
            raise WardenError("APPROVAL_PENDING", "the approval is not decided yet", 409)
        return await resume_run(run_id, req.approval_id, decision)

    @router.get("/{run_id}")
    async def get_run(run_id: str, who: Annotated[str, Depends(caller)]) -> dict[str, Any]:
        row = await (await get_pool()).fetchrow(
            "SELECT id, agent_id, user_id, policy_bundle_sha, status::text AS status, mode, error,"
            " langfuse_trace_id, tool_calls_count, denials_count, cost_usd, started_at, ended_at"
            " FROM runs WHERE id = $1",
            run_id,
        )
        if row is None:
            raise WardenError("NOT_FOUND", f"run {run_id!r} not found", 404)
        d = dict(row)
        if who == CLI_CALLER and run_id in finished:  # answer content: operator CLI only
            d["result"] = finished[run_id]
        d["policy_bundle_sha"] = d["policy_bundle_sha"].hex()
        d["cost_usd"] = float(d["cost_usd"])
        for k in ("started_at", "ended_at"):
            d[k] = d[k].isoformat() if d[k] else None
        return d

    return router


def _response(summary: dict[str, Any]) -> dict[str, Any]:
    """Only answer parts, the firewall's own codes and safe messages, and approval handles: never
    the content of a value that is not part of the answer, never an exception text. `step` in
    `blocked` / `approvals` is the firewall call index (1-based), not the plan step id."""
    return {
        "run_id": summary.get("run_id", ""),
        "status": summary.get("status", "failed"),
        "error_code": summary.get("error_code", ""),
        "answer_parts": summary.get("parts", []),
        "blocked": summary.get("blocked", []),
        "approvals": summary.get("approvals", []),
    }


def _leaf(e: BaseException) -> BaseException:
    """Unwrap task-group ExceptionGroups (MCP sessions raise them) to the first real error."""
    while isinstance(e, BaseExceptionGroup) and e.exceptions:
        e = e.exceptions[0]
    return e


async def _finish(
    pool: asyncpg.Pool,
    run_id: str,
    status: str,
    calls: list[ToolCall],
    trace_id: str | None,
    error: str | None,
) -> None:
    await pool.execute(
        "UPDATE runs SET status = $2::run_status, tool_calls_count = $3, langfuse_trace_id = $4,"
        " error = $5, ended_at = now() WHERE id = $1",
        run_id,
        status,
        len(calls),
        trace_id,
        error,
    )
