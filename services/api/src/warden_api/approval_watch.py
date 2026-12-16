"""Auto-resume: a background task per paused run polls the firewall's approval record and
resumes the run once it is decided (approved -> resubmit; rejected -> APPROVAL_REJECTED; expired
-> APPROVAL_TIMEOUT).

It reads the `approvals` table (the firewall's record) with the api's own database role: the
firewall's approval routes need an approver principal and reveal the call's arguments, and the api
must never forward a principal. The decision therefore always comes from the record, never from a
caller. It resumes through the same guarded path as POST /v1/runs/{id}/resume (per-run lock + CAS),
so a manual resume and the watcher cannot both resubmit. Tasks live in this process only: after a
restart the capability is gone, and `fail_orphans` ends such runs RUN_NOT_RESUMABLE.
"""

import asyncio
import logging
import os
from collections.abc import Awaitable, Callable
from typing import Any

import asyncpg
from warden_common.errors import WardenError

from warden_api.graph import Decision

log = logging.getLogger(__name__)

DEFAULT_POLL_S = 2.0
APPROVAL_SQL = (
    "SELECT a.status::text AS status, (a.expires_at < now()) AS expired, t.run_id,"
    " r.status::text AS run_status FROM approvals a JOIN tool_calls t ON t.id = a.tool_call_id"
    " JOIN runs r ON r.id = t.run_id WHERE a.id = $1"
)
ResumeFn = Callable[[str, str, Decision], Awaitable[dict[str, Any]]]
GetPool = Callable[[], Awaitable[asyncpg.Pool]]


def poll_seconds(env: dict[str, str] | None = None) -> float:
    """WARDEN_APPROVAL_POLL_SECONDS (default 2); an unusable value stops the api at startup."""
    raw = (os.environ if env is None else env).get("WARDEN_APPROVAL_POLL_SECONDS", "")
    if not raw:
        return DEFAULT_POLL_S
    try:
        value = float(raw)
    except ValueError:
        value = 0.0
    if not 0 < value <= 3600:
        raise ValueError("WARDEN_APPROVAL_POLL_SECONDS must be a number in (0, 3600]")
    return value


def decision_of(row: Any) -> Decision | None:
    """The run's next step from the approval record; None while it is still pending."""
    status = row["status"]
    if status == "approved":
        return "approved"
    if status == "rejected":
        return "rejected"
    if status == "expired" or (status == "pending" and row["expired"]):
        return "expired"
    if status == "pending":
        return None
    return "rejected"  # unknown status: fail closed


class ApprovalWatcher:
    def __init__(self, get_pool: GetPool, poll_s: float) -> None:
        self._get_pool = get_pool
        self._poll = poll_s
        self._tasks: dict[str, asyncio.Task[None]] = {}

    def start(self, run_id: str, approval_id: str, resume: ResumeFn) -> None:
        """Watch `approval_id` of `run_id` (one watcher per run; a later approval of the same run
        is picked up by the same task)."""
        task = self._tasks.get(run_id)
        if task is not None and not task.done():
            return
        self._tasks[run_id] = asyncio.create_task(self._watch(run_id, approval_id, resume))

    def active(self) -> int:
        return sum(1 for t in self._tasks.values() if not t.done())

    async def close(self) -> None:
        for t in self._tasks.values():
            t.cancel()
        await asyncio.gather(*self._tasks.values(), return_exceptions=True)
        self._tasks.clear()

    async def _watch(self, run_id: str, approval_id: str, resume: ResumeFn) -> None:
        while True:
            await asyncio.sleep(self._poll)
            try:
                row = await (await self._get_pool()).fetchrow(APPROVAL_SQL, approval_id)
                if row is None or row["run_id"] != run_id:
                    log.error("watch %s: approval record missing or of another run", run_id)
                    return
                if row["run_status"] not in ("waiting_approval", "running"):
                    return  # ended by someone else (manual resume, halt, restart sweep)
                decision = decision_of(row)
                if decision is None:
                    continue
                summary = await resume(run_id, approval_id, decision)
            except (
                WardenError
            ) as e:  # refused before anything ran: someone else resumed or ended it
                log.info("watch %s stopped: %s", run_id, e.code)
                return
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - a database blip: look again next tick
                log.error("watch %s poll failed: %s", run_id, type(e).__name__)
                continue
            if summary["status"] != "waiting_approval" or not summary["approvals"]:
                return
            approval_id = summary["approvals"][0]["approval_id"]  # paused on a later approval


async def fail_orphans(pool: Any, end_run: Callable[[str], Awaitable[None]]) -> int:
    """At startup: warden runs still open belong to a previous process whose capability is gone;
    they can never continue. End them RUN_NOT_RESUMABLE (firewall run ended too)."""
    rows = await pool.fetch(
        "UPDATE runs SET status = 'failed', error = 'RUN_NOT_RESUMABLE', ended_at = now()"
        " WHERE mode = 'warden' AND status IN ('running', 'waiting_approval') RETURNING id"
    )
    for r in rows:
        try:
            await end_run(r["id"])
        except WardenError as e:
            log.warning("end_run %s failed: %s", r["id"], e.code)
    return len(rows)
