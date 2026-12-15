"""POST /v1/runs and GET /v1/runs/{id}: run the C0 baseline agent and record it."""

import asyncio
import logging
import uuid
from collections.abc import Awaitable, Callable
from contextlib import AbstractAsyncContextManager
from typing import Annotated, Any, Literal

import asyncpg
from fastapi import APIRouter, Depends, Header
from pydantic import BaseModel
from warden_common import service_token
from warden_common.errors import Unauthenticated, WardenError
from warden_common.tracing import get_langfuse

from warden_api.baseline import Agent, ToolCall

log = logging.getLogger(__name__)

RUN_TIMEOUT_S = 300
BASELINE_AGENT = "agent:ops-assistant"

AgentFactory = Callable[[str, str, str], AbstractAsyncContextManager[Agent]]
GetPool = Callable[[], Awaitable[asyncpg.Pool]]


class RunRequest(BaseModel):
    user: str
    query: str
    mode: str
    planner: Literal["claude", "local"]


def build_router(secret: str, get_pool: GetPool, agent_factory: AgentFactory) -> APIRouter:
    def caller(authorization: Annotated[str | None, Header()] = None) -> str:
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise Unauthenticated()
        return service_token.verify(token, secret, "api")

    router = APIRouter(prefix="/v1/runs", dependencies=[Depends(caller)])

    @router.post("")
    async def create_run(req: RunRequest) -> dict[str, Any]:
        if req.mode != "baseline":
            raise WardenError("MODE_NOT_AVAILABLE", f"mode {req.mode!r} is not available yet", 400)
        pool = await get_pool()
        email = await pool.fetchval(
            "SELECT attributes->>'email' FROM principals WHERE id = $1 AND kind = 'user'",
            req.user,
        )
        if not email:
            raise WardenError("UNKNOWN_USER", f"no mailbox for user {req.user!r}", 400)
        run_id = f"run_{uuid.uuid4().hex[:16]}"
        await pool.execute(
            "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, mode)"
            " SELECT $1, a.id, $2, b.sha256, 'baseline' FROM agents a"
            " JOIN policy_bundles b ON b.id = a.policy_bundle_id WHERE a.id = $3",
            run_id,
            req.user,
            BASELINE_AGENT,
        )

        status, answer, error = "completed", "", None
        calls: list[ToolCall] = []
        trace_id = None
        try:
            with get_langfuse().start_as_current_observation(name="c0-run") as span:
                if set(span.trace_id) != {"0"}:  # all zeros when Langfuse is disabled
                    trace_id = span.trace_id
                async with agent_factory(req.planner, email, run_id) as agent:
                    try:
                        async with asyncio.timeout(RUN_TIMEOUT_S):
                            result = await agent.run(req.query)
                        answer = result.answer
                    finally:
                        calls = list(agent.calls)
        except WardenError:
            await _finish(pool, run_id, "failed", calls, trace_id)
            raise
        except Exception as e:  # a failed run is a result, not a server error
            log.exception("run %s failed", run_id)
            status, error = "failed", f"{type(e).__name__}: {str(e)[:200]}"
        await _finish(pool, run_id, status, calls, trace_id)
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

    @router.get("/{run_id}")
    async def get_run(run_id: str) -> dict[str, Any]:
        row = await (await get_pool()).fetchrow(
            "SELECT id, agent_id, user_id, policy_bundle_sha, status::text AS status, mode,"
            " langfuse_trace_id, tool_calls_count, denials_count, cost_usd, started_at, ended_at"
            " FROM runs WHERE id = $1",
            run_id,
        )
        if row is None:
            raise WardenError("NOT_FOUND", f"run {run_id!r} not found", 404)
        d = dict(row)
        d["policy_bundle_sha"] = d["policy_bundle_sha"].hex()
        d["cost_usd"] = float(d["cost_usd"])
        for k in ("started_at", "ended_at"):
            d[k] = d[k].isoformat() if d[k] else None
        return d

    return router


async def _finish(
    pool: asyncpg.Pool, run_id: str, status: str, calls: list[ToolCall], trace_id: str | None
) -> None:
    await pool.execute(
        "UPDATE runs SET status = $2::run_status, tool_calls_count = $3, langfuse_trace_id = $4,"
        " ended_at = now() WHERE id = $1",
        run_id,
        status,
        len(calls),
        trace_id,
    )
