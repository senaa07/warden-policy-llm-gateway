"""POST /v1/runs and GET /v1/runs/{id}: run the C0 baseline agent and record it."""

import asyncio
import json
import logging
import re
import uuid
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from contextlib import AbstractAsyncContextManager
from typing import Annotated, Any, Literal

import asyncpg
from fastapi import APIRouter, Depends, Header
from pydantic import BaseModel
from warden_common import service_token
from warden_common.codes import code_of
from warden_common.errors import Unauthenticated, WardenError
from warden_common.tracing import (
    add_trace_tags,
    flag_trace,
    run_trace,
    score_outcome,
    set_trace_metadata,
    tracing_enabled,
)

from warden_api.approval_watch import APPROVAL_SQL, ApprovalWatcher, decision_of
from warden_api.baseline import Agent, ToolCall
from warden_api.graph import Decision, RunState, resume_graph, run_graph
from warden_api.run_cleanup import forget_quietly
from warden_api.runtime import Runtime
from warden_api.spans import flag_message, outcome_of, run_tags

log = logging.getLogger(__name__)
TRACE_READ_S = 0.2  # trace-only reads never hold a run for long
_BACKGROUND: set[asyncio.Task[None]] = set()
_TRACE_ID = re.compile(r"[0-9a-f]{32}")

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


class WardenRuns:
    """The one start/resume path of a warden run: the service-token router (:8000) and the browser
    api (:8001) both call it. `prepare` validates and records the run (nothing has acted yet);
    `execute` drives the graph; `resume_run` is the single resume path (watcher and POST /resume)."""

    def __init__(
        self,
        get_pool: GetPool,
        get_runtime: GetRuntime | None,
        ensure_skills: EnsureSkills | None,
        agent_id: str = BASELINE_AGENT,
        watcher: ApprovalWatcher | None = None,
    ) -> None:
        self._get_pool = get_pool
        self._get_runtime = get_runtime
        self._ensure_skills = ensure_skills
        self._agent_id = agent_id
        self._watcher = watcher
        # set by the broker (WebRuns): a resume then becomes a step instead of running in process
        self.launch: Callable[[str], Awaitable[None]] | None = None
        # Runs finished by the auto-resume watcher have nobody waiting for the response: keep the
        # last results in memory (bounded) for GET /v1/runs/{id}.
        self.finished: OrderedDict[str, dict[str, Any]] = OrderedDict()

    async def pool(self) -> asyncpg.Pool:
        return await self._get_pool()

    def _remember(self, out: dict[str, Any]) -> None:
        self.finished[out["run_id"]] = out
        while len(self.finished) > FINISHED_KEPT:
            self.finished.popitem(last=False)

    async def create(self, user: str, query: str, planner: str) -> dict[str, Any]:
        run_id, state, rt = await self.prepare(user, query, planner)
        return await self.execute(run_id, state, rt)

    async def _validate(self, user: str) -> tuple[asyncpg.Pool, Any, list[str]]:
        """Skills valid, the user is known, the agent has a usable active bundle. Raises before any
        row exists."""
        if self._get_runtime is None or self._ensure_skills is None:
            raise WardenError("MODE_NOT_AVAILABLE", "warden mode is not configured", 503)
        await self._ensure_skills()  # fail closed: SKILLS_INVALID 503 before anything is recorded
        pool = await self._get_pool()
        if not await pool.fetchval(
            "SELECT 1 FROM principals WHERE id = $1 AND kind = 'user'", user
        ):
            raise WardenError("UNKNOWN_USER", f"unknown user {user!r}", 400)
        bundle = await pool.fetchrow(
            "SELECT b.sha256, b.data_json FROM agents a JOIN policy_bundles b"
            " ON b.id = a.policy_bundle_id WHERE a.id = $1 AND a.suspended_at IS NULL"
            " AND b.status = 'active'",
            self._agent_id,
        )
        tools = _capability_tools(bundle["data_json"]) if bundle else []
        if bundle is None or not tools:
            raise WardenError("RUN_NOT_RECORDED", "agent or its active bundle is not usable", 503)
        return pool, bundle, tools

    async def runtime(self) -> Runtime:
        assert self._get_runtime is not None
        return await self._get_runtime()

    async def preflight(self) -> None:
        """Whether a waiting run can start now: the skills check of a new run and the firewall
        ready. Raises when not; the runs then stay queued (nothing is claimed and failed)."""
        if self._ensure_skills is None:
            raise WardenError("MODE_NOT_AVAILABLE", "warden mode is not configured", 503)
        await self._ensure_skills()
        if not await (await self.runtime()).deps.firewall.ready():
            raise WardenError("FIREWALL_UNAVAILABLE", "firewall not ready", 503)

    async def record_queued(
        self,
        user: str,
        seal: Callable[[str], bytes],
        admission: Any,
        restricted_from: str | None = None,
    ) -> str:
        """A web run that waits for its turn: the row exists as `queued` with its question sealed
        (`seal(run_id)`, the run id is the associated data), the limits decided in the same
        transaction (`Admission.enqueue`). The bundle sha is the one in force now; the start updates
        it to the one in force then."""
        _, bundle, _ = await self._validate(user)
        run_id = f"run_{uuid.uuid4().hex[:16]}"
        await admission.enqueue(
            run_id, self._agent_id, user, bundle["sha256"], seal(run_id), restricted_from
        )
        return run_id

    async def prepare(
        self, user: str, query: str, planner: str, source: str = "service"
    ) -> tuple[str, RunState, Runtime]:
        pool, bundle, tools = await self._validate(user)
        assert self._get_runtime is not None
        rt = (
            await self._get_runtime()
        )  # before the row: a setup failure must not leave a running run
        run_id = f"run_{uuid.uuid4().hex[:16]}"
        # The run is bound to the agent's active bundle now; the firewall refuses a start if it
        # changed meanwhile (BUNDLE_CHANGED). The audit row exists before anything acts.
        if source == "service":  # the column default
            await pool.execute(
                "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, mode)"
                " VALUES ($1, $2, $3, $4, 'warden')",
                run_id,
                self._agent_id,
                user,
                bundle["sha256"],
            )
        else:
            await pool.execute(
                "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, mode, source)"
                " VALUES ($1, $2, $3, $4, 'warden', $5)",
                run_id,
                self._agent_id,
                user,
                bundle["sha256"],
                source,
            )
        state: RunState = {
            "run_id": run_id,
            "source": source,
            "agent_id": self._agent_id,
            "user_id": user,
            "query": query,
            "planner": planner,
            "capability_tools": tools,
        }
        return run_id, state, rt

    async def execute(self, run_id: str, state: RunState, rt: Runtime) -> dict[str, Any]:
        pool = await self._get_pool()
        out = await self._drive(
            pool,
            run_id,
            lambda: run_graph(rt.graph, rt.deps, state, timeout=RUN_TIMEOUT_S),
            user=state["user_id"],
            planner=state["planner"],
        )
        if out["status"] != "waiting_approval":
            await forget_quietly(pool, run_id)
        return out

    async def serve_cached(
        self, run_id: str, work: Callable[[], Awaitable[dict[str, Any]]], user: str, planner: str
    ) -> dict[str, Any]:
        """A run answered from a saved answer: the same recording and trace as any run, tagged."""
        return await self._drive(
            await self._get_pool(), run_id, work, user=user, planner=planner, cached=True
        )

    async def _drive(
        self,
        pool: asyncpg.Pool,
        run_id: str,
        work: Callable[[], Awaitable[dict[str, Any]]],
        user: str | None = None,
        planner: str | None = None,
        cached: bool = False,
    ) -> dict[str, Any]:
        """Run the graph (or a resume); the graph layer owns the timeout and ends the run on any
        failure, but only for the caller that actually executes it."""
        # a resume continues the run's stored trace: one run, one trace
        row = await pool.fetchrow(
            "SELECT langfuse_trace_id, user_id FROM runs WHERE id = $1", run_id
        )
        prior = row["langfuse_trace_id"] if row else None
        if prior is not None and not _TRACE_ID.fullmatch(str(prior)):
            prior = None  # not a trace id: start a fresh trace rather than reuse it
        if user is None and row:  # a resume: the run's user is on its row
            user = row["user_id"]
        agent = self._agent_id.removeprefix("agent:")
        tags = [agent, *([f"planner:{planner}"] if planner else [])]
        meta = {"agent": agent, **({"planner": planner} if planner else {})}
        meta.update(await _policy_meta(pool, run_id))
        with run_trace(
            f"warden run · {agent}",
            str(user or "unknown"),
            run_id,
            tags,
            trace_id=prior,
            metadata=meta,
        ) as span:
            if set(span.trace_id) != {"0"} and span.trace_id != prior:  # zeros: Langfuse is off
                try:
                    await pool.execute(
                        "UPDATE runs SET langfuse_trace_id = $2 WHERE id = $1",
                        run_id,
                        span.trace_id,
                    )
                except Exception as e:  # noqa: BLE001 - a missing trace id never stops a run
                    log.warning("trace id of %s not recorded: %s", run_id, type(e).__name__)
            summary = await work()
            if cached:  # served from a saved answer: no planner, extractor or tool ran
                add_trace_tags(span, ["cached"])
            out = _response(summary)
            if out["status"] != "running":  # a step in the middle of a run has no outcome yet
                await _finish_trace(pool, span, run_id, out)
        if out["status"] == "running":
            return out
        if out["status"] == "waiting_approval" and out["approvals"]:
            if self._watcher is not None:  # auto-resume once the firewall's record is decided
                self._watcher.start(run_id, out["approvals"][0]["approval_id"], self.resume_run)
        else:
            self._remember(out)
        return out

    async def resume_run(self, run_id: str, approval_id: str, decision: Decision) -> dict[str, Any]:
        """The one resume path (watcher and POST /resume): refusals raise WardenError untouched."""
        assert self._get_runtime is not None
        rt = await self._get_runtime()
        pool = await self._get_pool()
        out = await self._drive(
            pool,
            run_id,
            lambda: resume_graph(
                rt.graph,
                rt.deps,
                run_id,
                approval_id,
                decision,
                timeout=RUN_TIMEOUT_S,
                launch=self.launch,
            ),
        )
        if out["status"] not in ("running", "waiting_approval"):  # the broker: still running
            await forget_quietly(pool, run_id)
        return out


def build_router(
    secret: str,
    get_pool: GetPool,
    agent_factory: AgentFactory,
    agent_id: str = BASELINE_AGENT,
    get_runtime: GetRuntime | None = None,
    ensure_skills: EnsureSkills | None = None,
    watcher: ApprovalWatcher | None = None,
    service: "WardenRuns | None" = None,
) -> APIRouter:
    def caller(authorization: Annotated[str | None, Header()] = None) -> str:
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise Unauthenticated()
        return service_token.verify(token, secret, "api")

    router = APIRouter(prefix="/v1/runs", dependencies=[Depends(caller)])
    svc = service or WardenRuns(get_pool, get_runtime, ensure_skills, agent_id, watcher)
    finished = svc.finished

    @router.post("")
    async def create_run(req: RunRequest) -> dict[str, Any]:
        if req.mode == "warden":
            return await svc.create(req.user, req.query, req.planner)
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
            with run_trace(
                f"c0 run · {agent_id.removeprefix('agent:')}",
                req.user,
                run_id,
                [agent_id.removeprefix("agent:"), f"planner:{req.planner}"],
            ) as span:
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
        return await svc.resume_run(run_id, req.approval_id, decision)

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
        d["result_code"] = code_of(d["error"]) if d["error"] else None
        d["policy_bundle_sha"] = d["policy_bundle_sha"].hex()
        d["cost_usd"] = float(d["cost_usd"])
        for k in ("started_at", "ended_at"):
            d[k] = d[k].isoformat() if d[k] else None
        return d

    return router


async def _policy_meta(pool: asyncpg.Pool, run_id: str) -> dict[str, str]:
    """The run's policy bundle (name, version) for the trace; best effort, labels only."""
    if not tracing_enabled():
        return {}
    try:
        async with asyncio.timeout(TRACE_READ_S):
            row = await pool.fetchrow(
                "SELECT b.name, b.version FROM runs r JOIN policy_bundles b"
                " ON b.sha256 = r.policy_bundle_sha WHERE r.id = $1 LIMIT 1",
                run_id,
            )
        return {"policy": str(row["name"]), "policy_version": str(row["version"])} if row else {}
    except Exception:  # noqa: BLE001 - tracing never changes a run
        return {}


async def _finish_trace(pool: asyncpg.Pool, span: Any, run_id: str, out: dict[str, Any]) -> None:
    """Final status, outcome, counts, tags and score on the run's trace, from the run's own audit
    rows (effect and reason codes only) and the response. Best effort: nothing here can fail or
    delay a run beyond one short query."""
    try:
        if not tracing_enabled():
            return
        status, code = str(out["status"]), str(out.get("error_code") or "")
        effects: list[tuple[str, list[str]]] = []
        try:
            async with asyncio.timeout(TRACE_READ_S):
                rows = await pool.fetch(
                    "SELECT effect::text AS effect, reasons FROM policy_decisions"
                    " WHERE run_id = $1 ORDER BY chain_seq",
                    run_id,
                )
            effects = [(str(r["effect"]), [str(x) for x in r["reasons"]]) for r in rows]
        except Exception as e:  # noqa: BLE001
            log.debug("audit summary of %s unavailable: %s", run_id, type(e).__name__)
        n = {e: sum(1 for x, _ in effects if x == e) for e in {x for x, _ in effects}}
        outcome = outcome_of(status, code, out.get("blocked") or [])
        add_trace_tags(span, run_tags(outcome, status, code, effects))
        set_trace_metadata(
            span,
            {
                "final_status": status,
                "end_code": code,
                "outcome": outcome,
                "decisions": len(effects),
                "allowed": n.get("allow", 0) + n.get("allow_redacted", 0),
                "denied": n.get("deny", 0),
                "approvals": n.get("require_approval", 0),
                "redacted": n.get("allow_redacted", 0),
            },
        )
        safe = next((b.get("safe_message") for b in out.get("blocked") or []), "")
        if outcome in ("blocked", "failed"):
            flag_trace(span, "ERROR", flag_message(code, safe))
        elif outcome == "approval":
            asks = [rs for e, rs in effects if e == "require_approval"]  # the pending one: the last
            codes = ",".join(dict.fromkeys(r.split(":", 1)[0] for r in (asks[-1] if asks else [])))
            flag_trace(span, "WARNING", flag_message("approval required", codes))
        elif n.get("allow_redacted"):
            flag_trace(span, "WARNING", "redactions applied")
        task = asyncio.create_task(score_outcome(span.trace_id, outcome))  # never awaited: a slow
        _BACKGROUND.add(task)  # Langfuse must not delay the run's response
        task.add_done_callback(_BACKGROUND.discard)
    except Exception as e:  # noqa: BLE001 - tracing never changes a run
        log.debug("trace summary of %s failed: %s", run_id, type(e).__name__)


def _response(summary: dict[str, Any]) -> dict[str, Any]:
    """Only answer parts, the firewall's own codes and safe messages, and approval handles: never
    the content of a value that is not part of the answer, never an exception text. `step` in
    `blocked` / `approvals` is the firewall call index (1-based), not the plan step id."""
    reason = summary.get("error_code", "")
    return {
        "run_id": summary.get("run_id", ""),
        "status": summary.get("status", "failed"),
        "error_code": reason,
        "result_code": code_of(reason) if reason else None,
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
        " error = $5, ended_at = now(), queued_query = NULL WHERE id = $1",
        run_id,
        status,
        len(calls),
        trace_id,
        error,
    )
