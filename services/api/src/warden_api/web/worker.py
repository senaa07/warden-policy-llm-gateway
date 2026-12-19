"""Background execution of web runs: a bounded set of worker loops fed by the run queue.

`POST /api/v1/runs` records the run as `queued` (its question sealed in the row) and puts the id in
the queue (`run_queue.RunQueue`, main Redis). Each of `WARDEN_RUN_WORKERS` loops takes the next id in
turn order and CLAIMS it: `UPDATE ... WHERE status = 'queued'` is the only way a run starts, so a
duplicate id is harmless and a run starts at most once. The claim re-reads everything access depends
on (user enabled, agent not suspended, active bundle, capability tools), so access is judged when
the run starts, not when it was asked for. A refusal ends the run with a code through `abort_run`
(firewall run ended, `run_ended` event, so the UI's stream finishes).

A run paused at an approval returns from `execute` and frees its worker; resumes run outside the
queue (the approval watcher). Shutdown: claimed runs end RUN_INTERRUPTED / RUN_CANCELLED as before,
waiting runs stay `queued` and continue after the restart (`reconcile` refills Redis from Postgres).
"""

import asyncio
import json
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from warden_common.errors import WardenError

from warden_api.cache import Sealer
from warden_api.graph import RunState, abort_run
from warden_api.runs import WardenRuns, _capability_tools
from warden_api.web.admin_platform import read_chat_planner
from warden_api.web.run_queue import RunQueue
from warden_api.web.sessions import SessionUser

log = logging.getLogger(__name__)

DEFAULT_CONCURRENCY = 4
RECONCILE_S = 10.0
BACKOFF_MAX_S = 5.0
SEAL = "queue"  # Sealer purpose of the stored question

RunOne = Callable[[str], Awaitable[None]]


class RunWorker:
    """`concurrency` loops, each: next id from the queue, `run_one(id)`, repeat. A loop sleeps in
    the queue's blocking wait when nothing is queued (no polling), backs off while Redis or the
    database fail, and is restarted if it ever dies outside a run."""

    def __init__(self, concurrency: int = DEFAULT_CONCURRENCY) -> None:
        if concurrency < 1:
            raise ValueError("concurrency must be at least 1")
        self.concurrency = concurrency
        self._tasks: set[asyncio.Task[None]] = set()
        self._busy = 0
        self._closing = False
        self._queue: RunQueue | None = None
        self._run_one: RunOne | None = None
        self._gate: asyncio.Event | None = None

    def start(self, queue: RunQueue, run_one: RunOne, gate: asyncio.Event | None = None) -> None:
        """`gate` (the startup sweep is done) holds the loops back: a run claimed before it would be
        failed as an orphan of the previous process."""
        self._queue, self._run_one, self._gate = queue, run_one, gate
        for _ in range(self.concurrency):
            self._spawn()

    def _spawn(self) -> None:
        task = asyncio.create_task(self._loop())
        self._tasks.add(task)
        task.add_done_callback(self._done)

    def _done(self, task: asyncio.Task[None]) -> None:
        self._tasks.discard(task)
        if self._closing or task.cancelled():
            return
        # a loop only ends by a bug: say so and replace it, never lose a worker silently
        err = task.exception()
        log.error("run worker died: %s; restarting", type(err).__name__ if err else "exit")
        self._spawn()

    async def _loop(self) -> None:
        assert self._queue is not None and self._run_one is not None
        if self._gate is not None:
            await self._gate.wait()
        delay = 0.0
        while True:
            try:
                run_id = await self._queue.dequeue()
                if run_id is None:
                    await self._queue.wait()
                else:
                    await self._one(run_id)
                delay = 0.0
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - Redis or Postgres down: wait, then look again
                log.error("run worker: %s", type(e).__name__)
                delay = min(BACKOFF_MAX_S, max(0.25, delay * 2))
                await asyncio.sleep(delay)

    async def _one(self, run_id: str) -> None:
        self._busy += 1
        try:
            await self._run_one(run_id)  # type: ignore[misc]
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 - the run's own failure; the loop goes on
            log.error("run worker: run failed to start: %s", type(e).__name__)
            await asyncio.sleep(0.25)  # not a spin if the database is what is failing
        finally:
            self._busy -= 1

    def active(self) -> int:
        """Runs executing right now (a run waiting at an approval is not one)."""
        return self._busy

    def stop(self) -> None:
        """Cancel every loop at once (a claimed run ends as on shutdown)."""
        self._closing = True
        for t in self._tasks:
            t.cancel()

    async def close(self) -> None:
        tasks = list(self._tasks)
        self.stop()
        await asyncio.gather(*tasks, return_exceptions=True)


class WebRuns:
    """`start_web_run`: record a run for the session user and queue it; `run_one`: claim and run."""

    def __init__(
        self, service: WardenRuns, worker: RunWorker, queue: RunQueue, sealer: Sealer
    ) -> None:
        self.service = service
        self.worker = worker
        self.queue = queue
        self.sealer = sealer
        self._reconciler: asyncio.Task[None] | None = None

    def start(self, ready: asyncio.Event | None = None) -> None:
        self.worker.start(self.queue, self.run_one, ready)
        self._reconciler = asyncio.create_task(self._reconcile_loop(ready))

    async def close(self) -> None:
        if self._reconciler is not None:
            self._reconciler.cancel()
            await asyncio.gather(self._reconciler, return_exceptions=True)
        await self.worker.close()

    async def _reconcile_loop(self, ready: asyncio.Event | None) -> None:
        if ready is not None:
            await ready.wait()
        while True:
            try:
                n = await self.queue.reconcile(await self.service.pool())
                if n:
                    log.info("queue: %d waiting runs pushed back", n)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - try again next round
                log.warning("queue reconcile failed: %s", type(e).__name__)
            await asyncio.sleep(RECONCILE_S)

    async def start_web_run(self, user: SessionUser, query: str) -> str:
        """Returns the run id once the run is queued. Refusals (SKILLS_INVALID, no usable bundle,
        QUEUE_FULL, QUEUE_UNAVAILABLE) leave no open row: the row is written first (the id must not
        be in Redis before its row and sealed question exist) and ended in this same request when
        the queue refuses it. The user comes from the session, nothing else."""
        run_id = await self.service.record_queued(
            user.principal_id, lambda rid: self.sealer.seal(SEAL, query.encode(), rid)
        )
        try:
            await self.queue.enqueue(user.principal_id, run_id)
        except WardenError as e:
            await self._end_refused(run_id, e.code)
            raise
        return run_id

    async def _end_refused(self, run_id: str, code: str) -> None:
        try:
            await (await self.service.pool()).execute(
                "UPDATE runs SET status = 'failed', error = $2, ended_at = now(),"
                " queued_query = NULL WHERE id = $1 AND status = 'queued'",
                run_id,
                code,
            )
        except Exception as e:  # noqa: BLE001 - reconcile would otherwise start it: say so loudly
            log.error("refused run %s could not be ended: %s", run_id, type(e).__name__)

    async def cancel(self, user: SessionUser, run_id: str) -> bool:
        """The owner leaves the queue. False when the run is no longer queued (claimed, ended)."""
        pool = await self.service.pool()
        done = await pool.fetchval(
            "UPDATE runs SET status = 'failed', error = 'RUN_CANCELLED', ended_at = now(),"
            " queued_query = NULL WHERE id = $1 AND user_id = $2 AND status = 'queued'"
            " RETURNING id",
            run_id,
            user.principal_id,
        )
        if done is None:
            return False
        try:
            await self.queue.remove(user.principal_id, run_id)
        except WardenError:
            pass  # the id is still in Redis; its claim is refused and the worker drops it
        try:
            rt = await self.service.runtime()
            if rt.deps.events is not None:
                await rt.deps.events.emit(
                    run_id, "run_ended", decision="failed", code="RUN_CANCELLED"
                )
        except Exception as e:  # noqa: BLE001 - the row says cancelled; the stream ends on its check
            log.warning("run_ended of %s not recorded: %s", run_id, type(e).__name__)
        return True

    async def run_one(self, run_id: str) -> None:
        """Claim `run_id` and run it. Anything that is not a still-queued run is dropped."""
        svc = self.service
        pool = await svc.pool()
        rt = await svc.runtime()  # before the claim: a setup failure leaves the run queued
        # FOR UPDATE: a concurrent claim waits, then no longer matches status = 'queued'
        row = await pool.fetchrow(
            "WITH old AS (SELECT id, queued_query FROM runs WHERE id = $1 AND status = 'queued'"
            " AND ended_at IS NULL FOR UPDATE)"
            " UPDATE runs r SET status = 'running', queued_query = NULL FROM old WHERE r.id = old.id"
            " RETURNING r.user_id, r.agent_id, old.queued_query AS sealed",
            run_id,
        )
        if row is None:
            return
        sealed, user, agent = row["sealed"], row["user_id"], row["agent_id"]

        async def end(code: str) -> None:
            await abort_run(rt.deps, run_id, code)

        try:
            refusal, tools, sha = await self._judge(pool, user, agent)
            opened = (
                self.sealer.open(SEAL, bytes(sealed), run_id)
                if sealed is not None and not refusal
                else None
            )
            query = opened.decode() if opened else None
            if refusal or not tools:
                return await end(refusal or "BUNDLE_UNAVAILABLE")
            if not query:
                return await end("QUESTION_UNREADABLE")  # the key changed, or the blob is damaged
            await pool.execute("UPDATE runs SET policy_bundle_sha = $2 WHERE id = $1", run_id, sha)
            planner = await read_chat_planner(pool)
            state: RunState = {
                "run_id": run_id,
                "source": "web",
                "agent_id": agent,
                "user_id": user,
                "query": query,
                "planner": planner,
                "capability_tools": tools,
            }
            await svc.execute(run_id, state, rt)
        except asyncio.CancelledError:  # shutdown: a claimed run is never repeated
            await asyncio.shield(self._end_open(rt, run_id, "RUN_INTERRUPTED"))
            raise
        except Exception as e:  # noqa: BLE001 - only the class is logged
            log.error("web run %s failed outside the graph: %s", run_id, type(e).__name__)
            await self._end_open(rt, run_id, "INTERNAL_ERROR")

    @staticmethod
    async def _judge(pool: Any, user: str, agent: str) -> tuple[str, list[str], bytes | None]:
        """(refusal code or "", capability tools, bundle sha) as of now."""
        if not await pool.fetchval(
            "SELECT 1 FROM principals WHERE id = $1 AND kind = 'user' AND disabled_at IS NULL", user
        ):
            return "USER_DISABLED", [], None
        a = await pool.fetchrow(
            "SELECT a.suspended_at IS NOT NULL AS suspended, b.status::text AS bstatus,"
            " b.sha256, b.data_json FROM agents a JOIN policy_bundles b"
            " ON b.id = a.policy_bundle_id WHERE a.id = $1",
            agent,
        )
        if a is None:
            return "AGENT_UNAVAILABLE", [], None
        if a["suspended"]:
            return "AGENT_SUSPENDED", [], None
        if a["bstatus"] != "active":
            return "BUNDLE_UNAVAILABLE", [], None
        data = a["data_json"]
        return (
            "",
            _capability_tools(json.loads(data) if isinstance(data, str) else data),
            a["sha256"],
        )

    async def _end_open(self, rt: Any, run_id: str, code: str) -> None:
        try:
            pool = await self.service.pool()
            if await pool.fetchval(
                "SELECT status IN ('running', 'waiting_approval') FROM runs WHERE id = $1", run_id
            ):
                await abort_run(rt.deps, run_id, code)
        except Exception as e:  # noqa: BLE001 - nothing awaits this: log the class only
            log.error("ending web run %s failed: %s", run_id, type(e).__name__)
