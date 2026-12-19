"""Auto-resume: a background task per paused run polls the firewall's approval record and
resumes the run once it is decided (approved -> resubmit; rejected -> APPROVAL_REJECTED; expired
-> APPROVAL_TIMEOUT).

It reads the `approvals` table (the firewall's record) with the api's own database role: the
firewall's approval routes need an approver principal and reveal the call's arguments, and the api
must never forward a principal. The decision therefore always comes from the record, never from a
caller. It resumes through the same guarded path as POST /v1/runs/{id}/resume (per-run lock + CAS),
so a manual resume and the watcher cannot both resubmit. Tasks live in this process only: after a
restart `fail_orphans` leaves the runs whose checkpoint waits at an approval open and re-arms a
watcher for each; the resume path asks the firewall for a new capability (an approved call needs
one), and a refusal ends the run with the firewall's code. Runs that were mid-step end
RUN_INTERRUPTED.
"""

import asyncio
import contextvars
import functools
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
        self._targets: dict[str, str] = {}  # run -> the approval it is waiting on now

    def start(self, run_id: str, approval_id: str, resume: ResumeFn) -> None:
        """Watch the approval `run_id` is waiting on NOW. A live task for the run is retargeted
        (a manual resume may have re-paused the run on a later approval); otherwise one starts."""
        self._targets[run_id] = approval_id
        task = self._tasks.get(run_id)
        if task is not None and not task.done():
            return
        task = asyncio.create_task(self._watch(run_id, resume), context=contextvars.Context())
        self._tasks[run_id] = task
        task.add_done_callback(functools.partial(self._forget, run_id))

    def _forget(self, run_id: str, task: asyncio.Task[None]) -> None:
        if self._tasks.get(run_id) is task:
            del self._tasks[run_id]

    def active(self) -> int:
        return sum(1 for t in self._tasks.values() if not t.done())

    async def close(self) -> None:
        tasks = list(self._tasks.values())
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()
        self._targets.clear()

    def _done(self, run_id: str, watched: str) -> bool:
        """True when the task may exit. If the run was retargeted meanwhile (no await between this
        check and the return, so nothing can slip in), the task keeps going."""
        if self._targets.get(run_id) != watched:
            return False
        del self._targets[run_id]
        return True

    async def _watch(self, run_id: str, resume: ResumeFn) -> None:
        while True:
            await asyncio.sleep(self._poll)
            approval_id = self._targets[run_id]  # always the approval the run waits on now
            try:
                row = await (await self._get_pool()).fetchrow(APPROVAL_SQL, approval_id)
                if row is None or row["run_id"] != run_id:
                    log.error("watch %s: approval record missing or of another run", run_id)
                    if self._done(run_id, approval_id):
                        return
                    continue
                if row["run_status"] not in ("waiting_approval", "running"):
                    if self._done(run_id, approval_id):
                        return  # ended by someone else (halt, restart sweep)
                    continue
                decision = decision_of(row)
                if decision is None:
                    continue
                summary = await resume(run_id, approval_id, decision)
            except (
                WardenError
            ) as e:  # refused before anything ran: someone else resumed or ended it
                log.info("watch %s: %s", run_id, e.code)
                if (
                    e.code == "SERVICE_STARTING"
                ):  # the broker is not ready yet: look again next tick
                    continue
                if self._done(run_id, approval_id):
                    return
                continue  # the run moved on to another approval: watch that one
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - a database blip: look again next tick
                log.error("watch %s poll failed: %s", run_id, type(e).__name__)
                continue
            if summary["status"] == "waiting_approval" and summary["approvals"]:
                self._targets[run_id] = summary["approvals"][0]["approval_id"]  # a later approval
            elif self._done(run_id, approval_id):
                return


async def fail_orphans(
    pool: Any,
    end_run: Callable[[str], Awaitable[None]],
    events: Any = None,
    paused: Callable[[str], Awaitable[str | None]] | None = None,
) -> int:
    """At startup: warden runs this api drives (driver 'api'; the eval harness owns its own) that are
    still open belong to a previous process.

    A run paused at an approval survives: `paused(run_id)` returns the approval its checkpoint
    waits on (None when it is not paused there), and such a run is left open (the caller re-arms
    its watcher; the resume path asks the firewall for a new capability). Every other open run was
    mid-step, its work is lost: `running` ends RUN_INTERRUPTED, anything else RUN_NOT_RESUMABLE
    (firewall run ended too, and a `run_ended` event for web runs)."""
    # a run with a live broker step goes on by itself: its message or its lease decides, not this sweep
    keep: list[str] = [
        r["run_id"]
        for r in await pool.fetch(
            "SELECT DISTINCT run_id FROM run_steps WHERE status IN ('ready', 'working')"
        )
    ]
    if paused is not None:
        for r in await pool.fetch(
            "SELECT id FROM runs WHERE mode = 'warden' AND driver = 'api'"
            " AND status IN ('running', 'waiting_approval')"
        ):
            if r["id"] not in keep and await paused(r["id"]) is not None:
                keep.append(r["id"])
    rows = await pool.fetch(
        "UPDATE runs SET status = 'failed', error = CASE WHEN status = 'running'"
        " THEN 'RUN_INTERRUPTED' ELSE 'RUN_NOT_RESUMABLE' END, ended_at = now(), queued_query = NULL"
        " WHERE mode = 'warden' AND driver = 'api' AND status IN ('running', 'waiting_approval')"
        " AND NOT (id = ANY($1::text[])) RETURNING id, error",
        keep,
    )
    for r in rows:
        try:
            await end_run(r["id"])
        except Exception as e:  # noqa: BLE001 - the run is already marked; go on to the next
            log.warning("end_run %s failed: %s", r["id"], getattr(e, "code", type(e).__name__))
        if events is not None:  # only web runs write events (the emitter checks the source)
            try:
                await events.emit(r["id"], "run_ended", decision="failed", code=r["error"])
            except Exception as e:  # noqa: BLE001 - the trace never blocks startup
                log.warning("run_ended %s not recorded: %s", r["id"], type(e).__name__)
    return len(rows)
