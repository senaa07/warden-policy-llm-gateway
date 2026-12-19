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
import time
from collections.abc import Awaitable, Callable
from typing import Any

from warden_common.errors import WardenError

from warden_api.cache import Cache, Sealer
from warden_api.graph import RunState, _drop_answer_ctx, abort_run
from warden_api.runs import WardenRuns, _capability_tools
from warden_api.web.admin_platform import read_chat_planner
from warden_api.web.answer_cache import (
    LEAD_TTL_S,
    AnswerCache,
    answer_key,
    build_ctx,
    lookup_scope,
    refs_allowed,
    skills_digest,
)
from warden_api.web.run_events import label_refs
from warden_api.web.run_queue import RunQueue
from warden_api.web.sessions import SessionUser

log = logging.getLogger(__name__)

DEFAULT_CONCURRENCY = 4
RECONCILE_S = 10.0
HIT_TIMEOUT_S = 30.0  # lookup and the part of a hit before its answer event
EMIT_TIMEOUT_S = 10.0  # the answer event itself, after HIT_TIMEOUT_S is switched off
BACKOFF_MAX_S = 5.0
SEAL = "queue"  # Sealer purpose of the stored question

RunOne = Callable[[str], Awaitable[None]]
Precheck = Callable[[], Awaitable[None]]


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
        self._precheck: Precheck | None = None

    def start(
        self,
        queue: RunQueue,
        run_one: RunOne,
        gate: asyncio.Event | None = None,
        precheck: Precheck | None = None,
    ) -> None:
        """`gate` (the startup sweep is done) holds the loops back: a run claimed before it would be
        failed as an orphan of the previous process. `precheck` runs before a run is taken from the
        queue and raises when runs cannot start now (firewall down, skills invalid): the runs then
        stay queued and the loop backs off, instead of being claimed and failed one by one."""
        self._queue, self._run_one, self._gate, self._precheck = queue, run_one, gate, precheck
        for _ in range(self.concurrency):
            self._spawn()

    def _spawn(self) -> None:
        task = asyncio.create_task(self._loop())
        self._tasks.add(task)
        task.add_done_callback(self._done)

    def _done(self, task: asyncio.Task[None]) -> None:
        self._tasks.discard(task)
        if self._closing:
            return
        # a loop only ends by a bug (or a CancelledError that leaked out of a run): say so and
        # replace it, never lose a worker silently
        err = None if task.cancelled() else task.exception()
        log.error("run worker ended: %s; restarting", type(err).__name__ if err else "cancelled")
        self._spawn()

    async def _loop(self) -> None:
        assert self._queue is not None and self._run_one is not None
        if self._gate is not None:
            await self._gate.wait()
        delay = 0.0
        while True:
            try:
                if await self._queue.waiting() == 0:
                    await self._queue.wait()  # blocks until an enqueue: no polling
                else:
                    if self._precheck is not None:
                        await self._precheck()
                    run_id = await self._queue.dequeue()
                    if run_id is not None:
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
        self,
        service: WardenRuns,
        worker: RunWorker,
        queue: RunQueue,
        sealer: Sealer,
        cache: Cache | None = None,
        answer_ttl_s: int = 18000,
        max_wait_s: int = 3600,
        embedder: Callable[[], Any] | None = None,
        min_similarity: float = 2.0,
    ) -> None:
        self.max_wait_s = max_wait_s  # a run that waited longer is not started (RUN_EXPIRED)
        self.answers = (
            AnswerCache(cache, sealer, answer_ttl_s, embedder, min_similarity)
            if cache is not None and cache.enabled
            else None
        )
        # Runs parked behind a lead: still `queued` in Postgres and out of Redis (they hold no
        # worker). run id -> (user, answer key, deadline). Per process: a restart turns them into
        # ordinary queued runs (reconcile). `_nopark` holds runs that were woken: they never park or
        # lead again, so a leader that ends uncached releases them all at once.
        self._parked: dict[str, tuple[str, str, float]] = {}
        self._nopark: set[str] = set()
        # Answer keys whose run is still deciding (cache lookup, lead): key -> run id. Taken
        # synchronously in `_parked_behind_lead`, so two identical questions asked at the same instant
        # cannot both pass the check before either holds the lead. Held only until the decision
        # (served, took the lead, or runs without one), never for the whole run.
        self._deciding: dict[str, str] = {}
        self._unpark = asyncio.Event()
        self._unparker: asyncio.Task[None] | None = None
        self.service = service
        self.worker = worker
        self.queue = queue
        self.sealer = sealer
        self._reconciler: asyncio.Task[None] | None = None
        # Runs this process could not end because Postgres failed: claimed runs (question already
        # wiped, so reconcile would never see them) and refused runs (that reconcile must not start
        # after the user was told 503). Retried every round; only ids of this process.
        self._unended: dict[str, bool] = {}  # run id -> only if not yet started
        self._refused: dict[str, str] = {}  # run id -> the refusal code

    def start(self, ready: asyncio.Event | None = None) -> None:
        self.worker.start(self.queue, self.run_one, ready, self.service.preflight)
        self._reconciler = asyncio.create_task(self._reconcile_loop(ready))
        if self.answers is not None:
            self._unparker = asyncio.create_task(self._unpark_loop())

    async def close(self) -> None:
        for t in (self._reconciler, self._unparker):
            if t is not None:
                t.cancel()
                await asyncio.gather(t, return_exceptions=True)
        await self.worker.close()

    async def _reconcile_loop(self, ready: asyncio.Event | None) -> None:
        if ready is not None:
            await ready.wait()
        while True:
            try:
                await self._retry_ends()
                n = await self.queue.reconcile(
                    await self.service.pool(), skip={*self._refused, *self._parked}
                )
                if n:
                    log.info("queue: %d waiting runs pushed back", n)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - try again next round
                log.warning("queue reconcile failed: %s", type(e).__name__)
            await asyncio.sleep(RECONCILE_S)

    async def _retry_ends(self) -> None:
        for run_id, code in list(self._refused.items()):
            await self._end_refused(run_id, code)  # leaves the dict itself when it ends or is moot
        if self._unended:
            rt = await self.service.runtime()
            for run_id, unstarted in list(self._unended.items()):
                if await self._end_open(rt, run_id, "INTERNAL_ERROR", unstarted):
                    self._unended.pop(run_id, None)

    async def start_web_run(self, user: SessionUser, query: str, fresh: bool = False) -> str:
        """Returns the run id once the run is queued. Refusals (SKILLS_INVALID, no usable bundle,
        QUEUE_FULL, QUEUE_UNAVAILABLE) leave no open row: the row is written first (the id must not
        be in Redis before its row and sealed question exist) and ended in this same request when
        the queue refuses it. The user comes from the session, nothing else."""
        run_id = await self.service.record_queued(
            user.principal_id,
            lambda rid: self.sealer.seal(SEAL, (b"1" if fresh else b"0") + query.encode(), rid),
        )
        try:
            await self.queue.enqueue(user.principal_id, run_id)
        except WardenError as e:
            if await self._end_refused(run_id, e.code):
                raise
            if run_id in self._refused:
                raise  # could not be ended now: it is retried, and reconcile skips it meanwhile
            # no row matched: a worker already claimed it (the enqueue ran, only its reply was
            # lost), so the run is real and the user is told so rather than 503
        return run_id

    async def _end_refused(self, run_id: str, code: str) -> bool:
        """End a run the queue refused: failed, question wiped, `run_ended` emitted. False when it
        was not ended: no row matched (already claimed) or Postgres failed (the id is then kept in
        `_refused`, retried each round, and reconcile will not push it back)."""
        try:
            done = await (await self.service.pool()).fetchval(
                "UPDATE runs SET status = 'failed', error = $2, ended_at = now(),"
                " queued_query = NULL WHERE id = $1 AND status = 'queued' RETURNING id",
                run_id,
                code,
            )
        except Exception as e:  # noqa: BLE001 - reconcile would otherwise start it: say so loudly
            log.error("refused run %s could not be ended: %s", run_id, type(e).__name__)
            self._refused[run_id] = code
            return False
        if done is None:
            self._refused.pop(run_id, None)
            return False
        self._refused.pop(run_id, None)
        await self._emit_ended(run_id, code)
        return True

    async def _emit_ended(self, run_id: str, code: str) -> None:
        try:
            rt = await self.service.runtime()
            if rt.deps.events is not None:
                await rt.deps.events.emit(run_id, "run_ended", decision="failed", code=code)
        except Exception as e:  # noqa: BLE001 - the row says it ended; the stream ends on its check
            log.warning("run_ended of %s not recorded: %s", run_id, type(e).__name__)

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
        # the row is ended: finish the rest even if the request is dropped now
        await asyncio.shield(self._after_cancel(user.principal_id, run_id))
        return True

    async def end_cancelled(self, user: str, run_ids: list[str]) -> None:
        """The rest of `run_queue.cancel_waiting` (rows already ended in the caller's transaction):
        off the parked set and the queue, `run_ended` emitted. Safe to repeat."""
        for run_id in run_ids:
            await asyncio.shield(self._after_cancel(user, run_id))

    async def _after_cancel(self, user: str, run_id: str) -> None:
        self._parked.pop(run_id, None)
        self._nopark.discard(run_id)
        self.queue.parked.pop(run_id, None)
        try:
            await self.queue.remove(user, run_id)
        except WardenError:
            pass  # the id is still in Redis; its claim is refused and the worker drops it
        await self._emit_ended(run_id, "RUN_CANCELLED")

    async def run_one(self, run_id: str) -> None:
        """Claim `run_id` and run it. Anything that is not a still-queued run is dropped. Whatever
        goes wrong after the claim ends the run; when even that fails (Postgres down) the id is kept
        and the 10 s loop tries again, so a claimed run never stays `running` until a restart."""
        svc = self.service
        rt = await svc.runtime()  # before the claim: a setup failure leaves the run queued
        claimed = False
        parked = False
        try:
            if await self._parked_behind_lead(await svc.pool(), run_id):
                parked = True
                return  # still queued, holding no worker, until the lead ends (at most the lead TTL)
            row = await self._claim(await svc.pool(), run_id)
            if row is None:
                return
            if row["expired"]:
                await self._emit_ended(run_id, "RUN_EXPIRED")  # never started: no firewall run
                return
            claimed = True
            await self._start(rt, run_id, row)
        except asyncio.CancelledError:  # shutdown: a claimed run is never repeated
            await asyncio.shield(self._settle(rt, run_id, "RUN_INTERRUPTED", unstarted=not claimed))
            raise
        except Exception as e:  # noqa: BLE001 - only the class is logged
            log.error("web run %s failed outside the graph: %s", run_id, type(e).__name__)
            await self._settle(rt, run_id, "INTERNAL_ERROR", unstarted=not claimed)
        finally:
            self._release_slot(
                run_id
            )  # backstop: claim refused, expired, cancelled, error, shutdown
            if not parked:
                self._nopark.discard(run_id)  # whichever way the run left: never kept

    def _question(self, run_id: str, sealed: Any) -> tuple[str, bool] | None:
        """(question, fresh) from the sealed row value, or None when it cannot be opened."""
        opened = self.sealer.open(SEAL, bytes(sealed), run_id) if sealed is not None else None
        if not opened or opened[:1] not in (b"0", b"1") or len(opened) < 2:
            return None
        return opened[1:].decode(errors="replace"), opened[:1] == b"1"

    def _release_slot(self, run_id: str) -> None:
        """Give back the deciding slot of this run (if it holds one) and wake the parked runs."""
        gone = [k for k, r in self._deciding.items() if r == run_id]
        for k in gone:
            del self._deciding[k]
        if gone:
            self._unpark.set()

    async def _parked_behind_lead(self, pool: Any, run_id: str) -> bool:
        """Park a queued run whose answer key is led by another run (same question, same group
        scope). Never for `fresh`, for a run woken from parking, or on any doubt (then it just runs)."""
        if self.answers is None or run_id in self._nopark:
            return False
        try:
            row = await pool.fetchrow(
                "SELECT user_id, agent_id, queued_query FROM runs WHERE id = $1"
                " AND status = 'queued' AND ended_at IS NULL",
                run_id,
            )
            q = self._question(run_id, row["queued_query"]) if row is not None else None
            if q is None or q[1]:
                return False
            scope = await lookup_scope(pool, row["user_id"], q[0])
            if scope is None:
                return False
            rt = await self.service.runtime()
            key = answer_key(
                self.sealer, q[0], f"{row['agent_id']}|{scope[0]}",
                await read_chat_planner(pool), skills_digest(rt.deps.skills.values()),
            )  # fmt: skip
            # no await between this check and the set: one run per key decides at a time
            if self._deciding.get(key, run_id) == run_id:
                self._deciding[key] = run_id
                if not await self._lead_live(pool, key):
                    return False  # runs on, still holding the slot until its decision
                self._release_slot(run_id)
        except Exception as e:  # noqa: BLE001 - doubt: do not park
            log.warning("park check failed: %s", type(e).__name__)
            self._release_slot(run_id)
            return False
        self._parked[run_id] = (row["user_id"], key, time.monotonic() + LEAD_TTL_S)
        self.queue.parked[run_id] = row["user_id"]
        return True

    async def _lead_live(self, pool: Any, key: str) -> bool:
        """The lead exists and its run is `running` in Postgres. A lead left by a dead process (its
        run failed by the sweep, or gone) is released by compare-and-delete and is no lead. The
        leader's status is set by the claim, before it can take the lead, so a live leader is
        never judged dead; a doubt (Redis, Postgres) means no park."""
        assert self.answers is not None
        holder = await self.answers.lead_holder(key)
        if holder is None:
            return False
        if await pool.fetchval("SELECT status = 'running' FROM runs WHERE id = $1", holder):
            return True
        await self.answers.release_lead(key, holder)
        return False

    def _unpark_now(self) -> None:
        self._unpark.set()

    async def _unpark_loop(self) -> None:
        """Every second, or as soon as a lead is released: parked runs whose lead is gone (or whose
        wait reached the lead TTL) join the normal queue, all at once."""
        assert self.answers is not None
        while True:
            try:
                await asyncio.wait_for(self._unpark.wait(), 1.0)
            except TimeoutError:
                pass
            self._unpark.clear()
            for run_id, (user, key, deadline) in list(self._parked.items()):
                try:
                    pool = await self.service.pool()
                    if (
                        time.monotonic() < deadline
                        and (key in self._deciding or await self._lead_live(pool, key))
                        and not await self._expired(pool, run_id)
                    ):
                        continue
                    del self._parked[run_id]
                    self.queue.parked.pop(run_id, None)
                    self._nopark.add(run_id)
                    # admitted before: never refused for a per-user limit; its claim ends it if expired
                    await self.queue.enqueue(user, run_id, per_user=False)
                except asyncio.CancelledError:
                    raise
                except Exception as e:  # noqa: BLE001 - reconcile pushes it back within 10 s
                    log.warning("unpark failed: %s", type(e).__name__)

    async def _expired(self, pool: Any, run_id: str) -> bool:
        """The run waited longer than the limit (database clock; False when it is not queued)."""
        return bool(
            await pool.fetchval(
                "SELECT queued_at < now() - make_interval(secs => $2) FROM runs WHERE id = $1"
                " AND status = 'queued'",
                run_id,
                float(self.max_wait_s),
            )
        )

    async def _claim(self, pool: Any, run_id: str) -> Any:
        # FOR UPDATE: a concurrent claim waits, then no longer matches status = 'queued'.
        # started_at is the real start: durations, the list order and the kill-switch comparison
        # (a kill while the run waited is not "after it started") follow the execution, not the wait;
        # queued_at keeps the time the question was asked. A run that waited longer than the limit
        # (database clock, the same statement) is not started: it ends failed RUN_EXPIRED, question wiped.
        return await pool.fetchrow(
            "WITH old AS (SELECT id, queued_query, coalesce(queued_at < now() - make_interval("
            "secs => $2), false) AS expired FROM runs WHERE id = $1 AND status = 'queued'"
            " AND ended_at IS NULL FOR UPDATE)"
            " UPDATE runs r SET queued_query = NULL,"
            " status = CASE WHEN old.expired THEN 'failed'::run_status ELSE 'running'::run_status END,"
            " error = CASE WHEN old.expired THEN 'RUN_EXPIRED' END,"
            " ended_at = CASE WHEN old.expired THEN now() END,"
            " started_at = CASE WHEN old.expired THEN r.started_at ELSE now() END"
            " FROM old WHERE r.id = old.id"
            " RETURNING r.user_id, r.agent_id, old.queued_query AS sealed, old.expired AS expired",
            run_id,
            float(self.max_wait_s),
        )

    async def _start(self, rt: Any, run_id: str, row: Any) -> None:
        svc, pool = self.service, await self.service.pool()
        # The cache snapshot comes FIRST, before this run reads the user, the bundle, the groups or
        # anything else: a change after it makes the final save fail, a change before it is read by
        # the later reads. The scope is that of this execution (after the claim), not of the POST.
        snap = await self.answers.snapshot() if self.answers is not None else None
        sealed, user, agent = row["sealed"], row["user_id"], row["agent_id"]
        refusal, tools, sha = await self._judge(pool, user, agent)
        q = self._question(run_id, sealed) if sealed is not None and not refusal else None
        query = q[0] if q else None
        code = (
            refusal
            or ("" if tools else "BUNDLE_UNAVAILABLE")
            or (
                "" if query else "QUESTION_UNREADABLE"  # the key changed, or the blob is damaged
            )
        )
        if code:
            await self._settle(rt, run_id, code)
            return
        await pool.execute("UPDATE runs SET policy_bundle_sha = $2 WHERE id = $1", run_id, sha)
        planner = await read_chat_planner(pool)
        state: RunState = {
            "run_id": run_id,
            "source": "web",
            "agent_id": agent,
            "user_id": user,
            "query": query or "",
            "planner": planner,
            "capability_tools": tools,
        }
        try:
            if (
                self.answers is not None
                and q is not None
                and await self._cached_run(rt, state, snap, fresh=q[1])
            ):
                return
            await svc.execute(run_id, state, rt)
        finally:
            await _drop_answer_ctx(rt.deps, run_id)  # a lead is never kept past the run
            rt.deps.prestarted.pop(run_id, None)

    async def _cached_run(self, rt: Any, state: RunState, snap: Any, fresh: bool) -> bool:
        """Set up the run's cache context; serve a saved answer when there is one. True when the
        run was served (and ended); False to run normally (a miss, a timeout, any doubt). The lookup
        and the part of a hit before its answer event are under one timeout."""
        assert self.answers is not None
        run_id, user = state["run_id"], state["user_id"]
        try:
            ctx = await build_ctx(
                self.answers, snap, await self.service.pool(), run_id, user, state["agent_id"],
                state["planner"], state["query"], skills_digest(rt.deps.skills.values()),
            )  # fmt: skip
            if ctx is None:
                self._release_slot(run_id)
                return False
            ctx.on_release = self._unpark_now
            rt.deps.answers[run_id] = ctx
            if fresh:
                await self.answers.delete(ctx.key)  # a fresh run replaces the entry, or removes it
                return False
            finish = None
            try:
                async with asyncio.timeout(HIT_TIMEOUT_S) as limit:
                    entry = await self.answers.get(ctx.key)
                    similar = False
                    if entry is not None:
                        keys = [ctx.key]
                    else:  # an exact miss: a reworded question of the same bucket, same checks
                        keys = await self.answers.similar_keys(ctx)
                        similar = True
                    for i, k in enumerate(keys):
                        if i or entry is None:
                            entry = await self.answers.get(k)
                        if entry is not None and await refs_allowed(
                            rt.deps, entry, user, ctx.groups
                        ):
                            finish = await self._serve(rt, state, entry, limit)
                            if finish is not None and similar:
                                self.answers.cache.answer_similar += 1
                            break  # a served or failed hit is never retried: its start is used
            except TimeoutError:
                log.warning("saved answer timed out: the run goes on normally")
                finish = None
                # the timeout may have fired inside the firewall's start (no handler of _serve runs
                # for it): a run that goes on normally is never shown as a saved answer
                await asyncio.shield(
                    (await self.service.pool()).execute(
                        "UPDATE runs SET cached_from = NULL WHERE id = $1", run_id
                    )
                )
            # a refused reader check or a failed hit is a miss
            if finish is not None:
                self.answers.cache.answer_hits += 1
            else:
                self.answers.cache.answer_misses += 1
            if finish is not None:
                self._release_slot(run_id)  # decided: the next identical question is served at once
                await finish()
                return True
            if run_id not in self._nopark:
                ctx.led = await self.answers.take_lead(ctx.key, run_id)
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 - every cache doubt is a normal run
            log.warning("saved answer unavailable: %s", type(e).__name__)
        finally:
            self._release_slot(run_id)  # after the lead is taken (or not): then parked runs look
        return False

    async def _serve(
        self, rt: Any, state: RunState, entry: Any, limit: asyncio.Timeout | None = None
    ) -> Any:
        """A hit, up to its answer event: the firewall's start (agent, bundle, question), the literal
        parts derived again from THIS run's question, the answer event. Returns the function that
        ends the run, or None to run normally. Any failure before the answer event leaves the same
        run to continue as a normal run: the RunStart already obtained is handed to the graph (a
        second start is refused by the firewall) and `cached_from` is cleared; nothing of the saved
        answer was shown. A start whose reply was lost cannot be recovered: that run fails.
        `limit` (the hit's timeout) is switched off just before the answer event, which has a short
        bound of its own: a timeout that cut the event off after it was stored would let the same run
        write a second answer as a normal run."""
        deps, svc = rt.deps, self.service
        run_id, user, agent = state["run_id"], state["user_id"], state["agent_id"]
        pool = await svc.pool()
        try:
            await pool.execute(
                "UPDATE runs SET cached_from = $2 WHERE id = $1", run_id, entry.origin_run
            )
        except Exception as e:  # noqa: BLE001 - the origin run is gone: a miss
            log.info("saved answer not served: %s", type(e).__name__)
            return None
        try:
            rs = await deps.firewall.start_run(run_id, agent, user, state["query"])
        except Exception as e:  # noqa: BLE001 - refused, or the reply was lost
            log.info("saved answer not served: %s", type(e).__name__)
            await pool.execute("UPDATE runs SET cached_from = NULL WHERE id = $1", run_id)
            return None
        deps.prestarted[run_id] = rs  # until the answer event is written
        try:
            ids: list[str] = []
            for p in entry.parts:
                ids.append(
                    p["ref"]
                    if "ref" in p
                    else await deps.firewall.derive(
                        [rs.query_value_id], p["literal"], "text", "composed", run_id
                    )
                )
            refs = await label_refs(deps.firewall, [("answer", v) for v in ids])
            if len(refs) != len(ids) or deps.events is None:
                raise RuntimeError("answer labels incomplete")  # never a partial answer
            if limit is not None:
                limit.reschedule(None)
            async with asyncio.timeout(EMIT_TIMEOUT_S):
                await deps.events.emit(run_id, "answer", refs=refs)
        except asyncio.CancelledError:
            await asyncio.shield(
                pool.execute("UPDATE runs SET cached_from = NULL WHERE id = $1", run_id)
            )
            raise
        except Exception as e:  # noqa: BLE001 - class only
            log.warning("saved answer not shown: %s", type(e).__name__)
            await pool.execute("UPDATE runs SET cached_from = NULL WHERE id = $1", run_id)
            return None
        deps.prestarted.pop(run_id, None)  # the answer event is out: this run is served

        async def finish() -> None:
            async def work() -> dict[str, Any]:
                try:
                    try:
                        await deps.firewall.end_run(run_id)
                    except WardenError as e:
                        if e.code != "RUN_ENDED":
                            raise
                    done = await pool.fetchval(
                        "UPDATE runs SET status = 'completed', error = NULL, ended_at = now()"
                        " WHERE id = $1 AND status = 'running' RETURNING id",
                        run_id,
                    )
                    if done is None:
                        raise RuntimeError("run no longer running")
                    await deps.events.emit(run_id, "run_ended", decision="completed")
                    return {"run_id": run_id, "status": "completed", "parts": []}
                except Exception as e:  # noqa: BLE001 - class only; the run ends failed
                    log.error("saved answer of %s failed to end: %s", run_id, type(e).__name__)
                    return await abort_run(deps, run_id, "INTERNAL_ERROR")

            try:
                await svc.serve_cached(run_id, work, user, state["planner"])
            except Exception as e:  # noqa: BLE001 - the answer event is out: end, never run again
                log.error("saved answer of %s: trace failed: %s", run_id, type(e).__name__)
                await abort_run(deps, run_id, "INTERNAL_ERROR")

        return finish

    async def _settle(self, rt: Any, run_id: str, code: str, unstarted: bool = False) -> None:
        if not await self._end_open(rt, run_id, code, unstarted):
            self._unended[run_id] = unstarted

    async def _end_open(self, rt: Any, run_id: str, code: str, unstarted: bool = False) -> bool:
        """End the run if it is still `running` (a run paused at an approval is left alone: its
        watcher resumes it). True when it is not `running` afterwards. `unstarted` is for a claim
        whose reply was lost: then the row is only ours if the firewall's Start has not run yet
        (`query_value_id` still empty), so another process's live run is never touched."""
        try:
            pool = await self.service.pool()
            open_sql = "SELECT status = 'running' FROM runs WHERE id = $1" + (
                " AND query_value_id IS NULL" if unstarted else ""
            )
            if await pool.fetchval(open_sql, run_id):
                await abort_run(rt.deps, run_id, code)  # swallows its own errors: verify below
                return not await pool.fetchval(open_sql, run_id)
            return True
        except Exception as e:  # noqa: BLE001 - nothing awaits this: log the class only
            log.error("ending web run %s failed: %s", run_id, type(e).__name__)
            return False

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
