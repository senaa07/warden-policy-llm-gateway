"""GET /api/v1/runs/{id}/events: a run's events as server-sent events.

Order: subscribe to Redis, replay `run_events` after the client's last seq, then follow live.
Every wake-up (a Redis message, or the heartbeat timeout) re-reads the table for seq > last sent,
so an event is neither lost between replay and subscribe nor sent twice, and a lost Redis message
costs at most one heartbeat of delay. The `data` of an event is the row, never anything else.
"""

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, Query, Request
from starlette.responses import StreamingResponse
from starlette.types import Receive, Scope, Send
from warden_common.codes import code_of
from warden_common.errors import WardenError

from warden_api.web.app_state import pool_of
from warden_api.web.deps import current_user
from warden_api.web.run_events import channel
from warden_api.web.sessions import SessionUser, session_alive
from warden_api.web.visibility import is_final, run_not_found, visible_run

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1")

HEARTBEAT_S = 15.0
MAX_STREAMS_PER_USER = 50

_COLS = "seq, at, kind, tool, decision, code, message, refs, approval_id"


class StreamCounter:
    """Open streams per user in this process; released by the response, whatever ends it."""

    def __init__(self, limit: int = MAX_STREAMS_PER_USER) -> None:
        self.limit = limit
        self._n: dict[str, int] = {}

    def acquire(self, user: str) -> None:
        if self._n.get(user, 0) >= self.limit:
            raise WardenError("TOO_MANY_STREAMS", "too many open event streams", 429)
        self._n[user] = self._n.get(user, 0) + 1

    def release(self, user: str) -> None:
        n = self._n.get(user, 0) - 1
        if n > 0:
            self._n[user] = n
        else:
            self._n.pop(user, None)

    def open(self, user: str) -> int:
        return self._n.get(user, 0)


class _Stream(StreamingResponse):
    """Releases the user's stream slot when the response ends, finishes, fails or is cancelled
    by a client disconnect, including before the body generator ever started."""

    def __init__(self, body: AsyncIterator[str], counter: StreamCounter, user: str) -> None:
        super().__init__(
            body,
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )
        self._counter = counter
        self._user = user

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._counter.release(self._user)


def frame(row: Any) -> str:
    refs = row["refs"]
    data = {
        "seq": row["seq"],
        "at": row["at"].isoformat(),
        "kind": row["kind"],
        "tool": row["tool"],
        "decision": row["decision"],
        "code": row["code"],
        "result_code": code_of(row["code"]) if row["code"] else None,
        "message": row["message"],
        "refs": json.loads(refs) if isinstance(refs, str) else refs,
        "approval_id": row["approval_id"],
    }
    return f"id: {row['seq']}\nevent: {row['kind']}\ndata: {json.dumps(data)}\n\n"


async def _wait(ps: Any) -> bool:
    """True when a message arrived, False after HEARTBEAT_S of quiet. get_message also returns
    None for a swallowed subscribe confirmation, so it is retried until the deadline."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + HEARTBEAT_S
    while (left := deadline - loop.time()) > 0:
        if await ps.get_message(ignore_subscribe_messages=True, timeout=left) is not None:
            return True
    return False


async def _events(
    request: Request, user: SessionUser, run_id: str, after: int
) -> AsyncIterator[str]:
    pool = await pool_of(request)
    ps = request.app.state.redis.pubsub()
    loop = asyncio.get_running_loop()
    try:
        await ps.subscribe(channel(run_id))  # before the replay: nothing falls in between
        sent = after
        checked = loop.time()  # last session / run check, whatever the traffic
        closing = False
        while True:
            rows = await pool.fetch(
                f"SELECT {_COLS} FROM run_events WHERE run_id = $1 AND seq > $2 ORDER BY seq",
                run_id,
                sent,
            )
            for row in rows:
                yield frame(row)
                sent = row["seq"]
                if row["kind"] == "run_ended":
                    return
            if closing and not rows:
                return  # the run ended without a run_ended event left to send
            if loop.time() - checked >= HEARTBEAT_S:
                # every HEARTBEAT_S, even while events keep flowing: the login must still be
                # valid, and a run that is over (or not a web run) has nothing more to stream
                checked = loop.time()
                if not await session_alive(pool, user.session_hash):
                    return
                run = await pool.fetchrow(
                    "SELECT status::text AS status, error, source FROM runs WHERE id = $1", run_id
                )
                if run is None or run["source"] != "web" or is_final(run):
                    closing = True  # one more read first: a last event may just have landed
                    continue
            if rows:
                continue  # more may have landed while these were sent
            if not await _wait(ps):  # quiet for a heartbeat: keep the proxy open
                yield ": keepalive\n\n"
    finally:
        try:
            await ps.aclose()
        except Exception as e:  # noqa: BLE001 - never mask the stream's own ending
            log.warning("pubsub close failed: %s", type(e).__name__)


def _after(header: str | None, query: str | None) -> int:
    raw = header if header is not None else query
    if raw is None or raw == "":
        return 0
    if not raw.isascii() or not raw.isdigit() or len(raw) > 9:
        raise WardenError("BAD_REQUEST", "Last-Event-ID must be a sequence number", 422)
    return int(raw)


@router.get("/runs/{run_id}/events")
async def run_events_stream(
    run_id: str,
    request: Request,
    user: Annotated[SessionUser, Depends(current_user)],
    last_event_id: Annotated[str | None, Header()] = None,
    last_event_id_q: Annotated[str | None, Query(alias="last_event_id")] = None,
) -> StreamingResponse:
    after = _after(last_event_id, last_event_id_q)
    if await visible_run(await pool_of(request), user, run_id) is None:
        raise run_not_found()
    counter: StreamCounter = request.app.state.streams
    counter.acquire(user.principal_id)
    return _Stream(_events(request, user, run_id, after), counter, user.principal_id)
