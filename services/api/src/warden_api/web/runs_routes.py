"""POST /api/v1/runs: start a background run for the logged-in user."""

import uuid
from typing import Annotated, Any, Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from warden_common.errors import WardenError

from warden_api.web.app_state import pool_of
from warden_api.web.deps import csrf_checked
from warden_api.web.sessions import SessionUser
from warden_api.web.visibility import run_not_found, visible_run

router = APIRouter(prefix="/api/v1")

QUERY_MAX = 2000

# Sliding window per user in a sorted set. KEYS: the set. ARGV: window ms, limit, member suffix.
# The Redis clock is the only clock (the api may run on several hosts later). Returns 1 when a
# slot was taken, 0 when the user is at the limit (nothing added then).
_ADMIT = """
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[1], 0, now - tonumber(ARGV[1]))
if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[2]) then return 0 end
redis.call('ZADD', KEYS[1], now, now .. ':' .. ARGV[3])
redis.call('PEXPIRE', KEYS[1], ARGV[1])
return 1
"""


class RunBody(BaseModel):
    model_config = ConfigDict(extra="forbid")  # a `user` field is a 422, never a principal
    query: str = Field(min_length=1, max_length=QUERY_MAX)
    fresh: bool = False  # skip the saved answer and replace it
    # the user's confirmation after a stop for LLM_CONFIDENTIALITY_EXCEEDED; checked in the database
    restricted_from: Annotated[str | None, Field(pattern=r"^run_[0-9a-f]{16}$")] = None


class ConfirmBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approval_id: str = Field(min_length=1, max_length=100)
    decision: Literal["confirm", "decline"]


def runs_key(user: str) -> str:
    return f"warden:runs:{user}"


async def admit(redis: Any, user: str, limit: int, window_s: int) -> None:
    """Take one slot of the user's run window or raise 429 RUN_LIMIT."""
    try:
        ok = await redis.eval(_ADMIT, 1, runs_key(user), window_s * 1000, limit, uuid.uuid4().hex)
    except Exception as e:
        raise WardenError("RUN_LIMIT_UNAVAILABLE", "run limiter not available", 503) from e
    if int(ok) != 1:
        raise WardenError("RUN_LIMIT", "too many runs started recently, try again later", 429)


@router.post("/runs", status_code=202)
async def create_run(
    body: RunBody, request: Request, user: Annotated[SessionUser, Depends(csrf_checked)]
) -> JSONResponse:
    ready = request.app.state.ready
    if ready is not None and not ready.is_set():  # the startup sweep has not finished
        raise WardenError("STARTING", "the api is starting, try again shortly", 503)
    s = request.app.state.settings
    # The slot is taken before the run is recorded: a refusal below (SKILLS_INVALID,
    # RUN_NOT_RECORDED) still counts against the user's window.
    await admit(request.app.state.redis, user.principal_id, s.run_limit, s.run_window_s)
    run_id = await request.app.state.web_runs.start_web_run(
        user, body.query, body.fresh, body.restricted_from
    )
    return JSONResponse({"run_id": run_id}, status_code=202)


@router.post("/runs/{run_id}/cancel")
async def cancel_run(
    run_id: str, request: Request, user: Annotated[SessionUser, Depends(csrf_checked)]
) -> dict[str, Any]:
    """A waiting run is cancelled by its owner (nobody else, admins included) and only while it is
    still queued: ends RUN_CANCELLED, the question is wiped from the row."""
    run = await visible_run(await pool_of(request), user, run_id)
    if run is None:
        raise run_not_found()
    if run["user_id"] != user.principal_id:
        raise WardenError("FORBIDDEN", "only the owner may cancel a run", 403)
    if not await request.app.state.web_runs.cancel(user, run_id):
        raise WardenError("NOT_QUEUED", "the run is no longer waiting", 409)
    return {"run_id": run_id, "status": "failed", "error_code": "RUN_CANCELLED"}


@router.post("/runs/{run_id}/confirm")
async def confirm_run(
    run_id: str,
    body: ConfirmBody,
    request: Request,
    user: Annotated[SessionUser, Depends(csrf_checked)],
) -> dict[str, str]:
    """The run's own user confirms or declines a waiting call. The firewall owns the decision (the
    exact arguments, the deadline, single use) and records it; the approval watcher resumes the run."""
    pool = await pool_of(request)
    run = await visible_run(pool, user, run_id)
    if run is None:
        raise run_not_found()
    if run["user_id"] != user.principal_id:
        raise WardenError("FORBIDDEN", "only the run's user may confirm", 403)
    if not await pool.fetchval(
        "SELECT EXISTS (SELECT 1 FROM approvals a JOIN tool_calls tc ON tc.id = a.tool_call_id"
        " WHERE a.id = $1 AND tc.run_id = $2 AND a.kind = 'user_confirm')",
        body.approval_id,
        run_id,
    ):
        raise WardenError("NOT_FOUND", "nothing to confirm", 404)
    await request.app.state.firewall.approvals_call(
        "POST",
        f"/v1/approvals/{quote(body.approval_id, safe='')}/decide",
        user.principal_id,
        {"decision": "approve" if body.decision == "confirm" else "reject", "comment": ""},
    )
    return {"status": "confirmed" if body.decision == "confirm" else "declined"}
