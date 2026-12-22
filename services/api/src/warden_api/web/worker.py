"""Background execution of web runs: admission from Postgres, then one message per step.

`POST /api/v1/runs` records the run as `queued` (its question sealed in the row). The only waiting
line is those rows. `Admission` starts the next one when there is room (the user with the fewest runs
in flight first, then the oldest question): under one lock it turns the row `running` and inserts
step 1, and the broker (`StageRunner`, one handler per stage, `driver.StepDriver`) does the rest, one
graph node per message. The start step (`begin`) re-reads everything access depends on (user enabled,
agent not suspended, active bundle, capability tools), so access is judged when the run starts. A
refusal ends the run with a code through `abort_run`. A run paused at an approval holds no step.
Users are never told a place in line: only "waiting to start".
"""

import asyncio
import hashlib
import json
import logging
import os
import time
from collections.abc import Callable
from typing import Any

from warden_common.errors import WardenError

from warden_api.admission import Admission
from warden_api.broker import Broker
from warden_api.cache import Cache, Sealer
from warden_api.driver import StepDriver
from warden_api.graph import RunState, _drop_answer_ctx, abort_run
from warden_api.run_steps import Claim, RunSteps
from warden_api.runs import WardenRuns, _capability_tools
from warden_api.shared_limits import Replicas, SharedSlots
from warden_api.stages import Budget, Limit, StageRunner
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
from warden_api.web.sessions import SessionUser

log = logging.getLogger(__name__)

ADMIT_S = 5.0  # the safety net: look at the line at least this often
HIT_TIMEOUT_S = 30.0  # lookup and the part of a hit before its answer event
EMIT_TIMEOUT_S = 10.0  # the answer event itself, after HIT_TIMEOUT_S is switched off
SEAL = "queue"  # Sealer purpose of the stored question
EXTRA_IN_FLIGHT = 2  # runs in flight at most: the sum of the stage limits plus this
STAGES = ("control", "plan", "extract", "tool")


class WebRuns:
    """`start_web_run`: record a run for the session user, it waits as a `queued` row;
    `start`: the admission loop and the stage runner."""

    def __init__(
        self,
        service: WardenRuns,
        redis: Any,
        sealer: Sealer,
        cache: Cache | None = None,
        answer_ttl_s: int = 18000,
        max_wait_s: int = 3600,
        embedder: Callable[[], Any] | None = None,
        min_similarity: float = 2.0,
        limits: dict[str, int] | None = None,
        max_total: int = 100,
        max_per_user: int = 10,
        in_flight_per_user: int = 4,
    ) -> None:
        self.max_wait_s = max_wait_s  # a run that waited longer is not started (RUN_EXPIRED)
        self.max_total, self.max_per_user = max_total, max_per_user
        self.in_flight_per_user = in_flight_per_user
        self.limits = {"control": 8, "plan": 1, "extract": 2, "tool": 8, **(limits or {})}
        self.model_budget = self.limits.pop("model", 2)
        self.replicas = Replicas(redis, sum(self.limits.values()) + EXTRA_IN_FLIGHT)
        self.answers = (
            AnswerCache(cache, sealer, answer_ttl_s, embedder, min_similarity)
            if cache is not None and cache.enabled
            else None
        )
        # Runs parked behind a lead: still `queued` in Postgres, never admitted (so never in flight).
        # run id -> (user, answer key, deadline). Per process: a restart turns them into ordinary
        # waiting runs. `_nopark` holds runs that were woken: they never park or lead again.
        self._parked: dict[str, tuple[str, str, float]] = {}
        self._nopark: set[str] = set()
        # Answer keys whose run is still deciding (cache lookup, lead): key -> run id. Taken
        # synchronously in `_parked_behind_lead`, so two identical questions asked at the same
        # instant cannot both pass the check before either holds the lead.
        self._deciding: dict[str, str] = {}
        self._unpark = asyncio.Event()
        self.service, self.redis, self.sealer = service, redis, sealer
        self._tasks: list[asyncio.Task[None]] = []
        self._build_lock = asyncio.Lock()
        self.admission: Admission | None = None
        self.runner: StageRunner | None = None
        self.driver: StepDriver | None = None
        self._unended: dict[str, bool] = {}  # run id -> only if not yet started (Postgres failed)
        self._refused: dict[str, str] = {}  # run id -> the refusal code

    def capacity(self) -> int:
        """Runs in flight at most, over all live api copies (admission counts them all)."""
        return self.replicas.total()

    async def build(self) -> None:
        async with self._build_lock:
            if self.runner is None:
                await self._build()

    async def _build(self) -> None:
        pool = await self.service.pool()
        steps = RunSteps(pool)
        self.admission = Admission(
            pool,
            self.capacity,
            self.max_wait_s,
            self.max_total,
            self.max_per_user,
            self.in_flight_per_user,
        )
        self.steps = steps
        self.driver = StepDriver(self.service, steps, self.begin, self._settled)
        self.service.launch = self._launch_resume
        self.runner = StageRunner(
            Broker(self.redis, f"{os.uname().nodename}-{os.getpid()}"),
            steps,
            self.driver.handlers(),
            {s: Limit(n) for s, n in self.limits.items()},
            Budget(self.model_budget),
            self.driver.end,
            slots=SharedSlots(self.redis),
        )

    async def _drop_old_queue(self) -> None:
        """The old run queue (before the broker) left four kinds of keys. They hold only run ids and
        user ids, and the waiting runs are rows in Postgres now. Deleted by exact name, never by
        pattern: `warden:q:owner` (run -> user), `warden:q:users`, `warden:q:wake`, and one
        `warden:q:u:<user>` per user found in the owner hash."""
        try:
            owners = await self.redis.hvals("warden:q:owner")
            keys = [f"warden:q:u:{u.decode() if isinstance(u, bytes) else u}" for u in set(owners)]
            await self.redis.delete(*keys, "warden:q:owner", "warden:q:users", "warden:q:wake")
        except Exception as e:  # noqa: BLE001 - leftovers are harmless
            log.warning("old queue keys not removed: %s", type(e).__name__)

    async def _launch_resume(self, run_id: str) -> None:
        """A resume after an approval is the run's next step (never two executions at once)."""
        assert self.runner is not None
        seq = await self.steps.append(run_id, "control")
        if seq is None:
            raise WardenError("RUN_BUSY", "the run is already being executed", 409)
        await self.runner.broker.publish("control", run_id, seq)

    def start(self, ready: asyncio.Event | None = None) -> None:
        t = asyncio.create_task(self._main(ready))
        t.add_done_callback(self._ended)
        self._tasks.append(t)
        if self.answers is not None:
            self._tasks.append(asyncio.create_task(self._unpark_loop()))

    @staticmethod
    def _ended(t: "asyncio.Task[None]") -> None:
        if not t.cancelled() and t.exception() is not None:
            log.error("run broker stopped: %s", type(t.exception()).__name__)

    async def _main(self, ready: asyncio.Event | None) -> None:
        """After the startup sweep: the stage runner, then the admission loop."""
        if ready is not None:
            await ready.wait()
        while self.runner is None:
            try:
                await self.build()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - Postgres not ready: again
                log.warning("run broker not built: %s", type(e).__name__)
                await asyncio.sleep(1)
        assert self.admission is not None
        await self._drop_old_queue()
        self.runner.start()
        self._tasks.append(asyncio.create_task(self.replicas.run()))  # counted once it works
        while True:
            self.admission.wake.clear()  # before the look: a kick during it is not lost
            try:
                await self._retry_ends()
                await self._admit_some()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - the runs stay queued; look again
                log.warning("admission: %s", type(e).__name__)
            try:
                await asyncio.wait_for(self.admission.wake.wait(), ADMIT_S)
            except TimeoutError:
                pass

    async def _admit_some(self) -> None:
        """Start waiting runs while there is room. Runs wait when the skills or the firewall are
        not ready (nothing is claimed and failed one by one)."""
        assert self.admission is not None
        adm, pool = self.admission, await self.service.pool()
        skip = {*self._parked, *self._refused}
        await self.service.preflight()
        while await adm.in_flight() < self.capacity():
            ids = await adm.candidates(skip)
            if not ids:
                return
            run_id = ids[0]
            skip.add(run_id)
            if await self._parked_behind_lead(pool, run_id):
                continue  # still queued, holding no step, until the lead ends
            try:
                got = await adm.claim(run_id)
            except BaseException:
                self._release_slot(run_id)
                raise
            if got is not None and got.expired:
                await self._emit_ended(run_id, "RUN_EXPIRED")  # never started: no firewall run
            if got is None or got.expired:
                self._release_slot(run_id)
            if got is not None and not got.expired and self.runner is not None:
                await self.runner.broker.publish("control", run_id, 1)

    async def _settled(self, run_id: str, out: dict[str, Any]) -> None:
        """A run ended or paused: there is room in the line."""
        self._release_slot(run_id)
        if self.admission is not None:
            self.admission.kick()

    def kill(self) -> None:
        """Stop taking and running work now (sync): the next process continues from Postgres."""
        for t in self._tasks:
            t.cancel()
        if self.runner is not None:
            self.runner.kill()

    async def close(self) -> None:
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        await self.replicas.leave()  # before the drain: this copy takes no new work
        if self.runner is not None:
            await self.runner.stop()

    async def _retry_ends(self) -> None:
        for run_id, code in list(self._refused.items()):
            await self._end_refused(run_id, code)  # leaves the dict itself when it ends or is moot
        if self._unended:
            rt = await self.service.runtime()
            for run_id, unstarted in list(self._unended.items()):
                if await self._end_open(rt, run_id, "INTERNAL_ERROR", unstarted):
                    self._unended.pop(run_id, None)

    async def start_web_run(
        self,
        user: SessionUser,
        query: str,
        fresh: bool = False,
        restricted_from: str | None = None,
    ) -> str:
        """Returns the run id once the run is waiting. Refusals (SKILLS_INVALID, no usable bundle,
        QUEUE_FULL, QUEUE_USER_LIMIT, RESTRICTED_REFUSED) leave no row. The user comes from the
        session, nothing else. `restricted_from` is the user's confirmation after a stop for
        LLM_CONFIDENTIALITY_EXCEEDED: checked here against the stopped run, then stored on the row."""
        await self.build()
        if restricted_from is not None and not await self._confirmable(
            user.principal_id, restricted_from, query
        ):
            raise WardenError("RESTRICTED_REFUSED", "this confirmation is not possible", 409)
        run_id = await self.service.record_queued(
            user.principal_id,
            lambda rid: self.sealer.seal(SEAL, (b"1" if fresh else b"0") + query.encode(), rid),
            self.admission,
            restricted_from,
        )
        return run_id

    async def _confirmable(self, user: str, old: str, query: str) -> bool:
        """The stopped run is this user's own web run, ended LLM_CONFIDENTIALITY_EXCEEDED, not itself
        a confirmed run, and its question is this one (the content hash of its query value; the
        question itself is never kept). Any other answer is the same refusal."""
        pool = await self.service.pool()
        return bool(
            await pool.fetchval(
                'SELECT EXISTS (SELECT 1 FROM runs r JOIN "values" v ON v.id = r.query_value_id'
                " WHERE r.id = $1 AND r.user_id = $2 AND r.source = 'web' AND r.status = 'failed'"
                " AND r.error = 'LLM_CONFIDENTIALITY_EXCEEDED' AND r.restricted_from IS NULL"
                " AND v.content_sha256 = $3)",
                old,
                user,
                hashlib.sha256(query.encode()).digest(),
            )
        )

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
        """The rest of `admission.cancel_waiting` (rows already ended in the caller's transaction):
        off the parked set and the queue, `run_ended` emitted. Safe to repeat."""
        for run_id in run_ids:
            await asyncio.shield(self._after_cancel(user, run_id))

    async def _after_cancel(self, user: str, run_id: str) -> None:
        self._parked.pop(run_id, None)
        self._nopark.discard(run_id)
        await self._emit_ended(run_id, "RUN_CANCELLED")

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
                "SELECT user_id, agent_id, queued_query, restricted_from FROM runs WHERE id = $1"
                " AND status = 'queued' AND ended_at IS NULL",
                run_id,
            )
            if row is not None and row["restricted_from"] is not None:
                return False  # a confirmed run never joins a saved answer's lead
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
                    self._nopark.add(run_id)
                    if self.admission is not None:  # waits as before: its claim ends it if expired
                        self.admission.kick()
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

    async def begin(self, claim: Claim) -> RunState | None:
        """The first step of a run: the input of its first checkpoint, or None when this ended the
        run itself (refused, or served from a saved answer). The question stays sealed in the row
        until the checkpoint holds it (the driver wipes it then), so a repeated first step can read
        it again."""
        run_id, rt, pool = claim.run_id, await self.service.runtime(), await self.service.pool()
        row = await pool.fetchrow(
            "SELECT user_id, agent_id, queued_query AS sealed, ended_at, restricted_from IS NOT NULL"
            " AS restricted FROM runs WHERE id = $1"
            " AND status = 'running'",
            run_id,
        )
        if row is None:
            return None
        if await pool.fetchval(
            "SELECT EXISTS (SELECT 1 FROM run_events WHERE run_id = $1 AND kind = 'answer')", run_id
        ):  # a stop after a saved answer's event: end the run, never answer a second time
            await self._end_served(rt.deps, pool, run_id)
            return None
        if row["ended_at"] is not None:  # a stop between the firewall's end and the status
            await self._settle(rt, run_id, "RUN_INTERRUPTED")
            return None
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
            return None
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
        if row["restricted"]:  # read from the row, here and on every repeated first step
            state["restricted"] = True
        try:
            if (
                self.answers is not None
                and not row[
                    "restricted"
                ]  # a confirmed run: no saved answer is used, joined or written
                and q is not None
                and await self._cached_run(rt, state, snap, fresh=q[1])
            ):
                return None
        except BaseException:
            await _drop_answer_ctx(rt.deps, run_id)  # a lead is never kept past a failed start
            rt.deps.prestarted.pop(run_id, None)
            raise
        return state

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
            origin = await pool.fetchval(
                "SELECT refs::text FROM run_events WHERE run_id = $1 AND kind = 'answer'"
                " ORDER BY seq DESC LIMIT 1",
                entry.origin_run,
            )
            was = json.loads(origin) if origin else []
            # the field of each part is the origin answer's, by position; an unknown one is not served
            if len(was) != len(ids) or any("field" not in r for r in was):
                raise RuntimeError("answer fields unknown")
            refs = await label_refs(
                deps.firewall, [("answer", v, r["field"]) for v, r in zip(ids, was, strict=True)]
            )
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
                return await self._end_served(deps, pool, run_id)

            try:
                await svc.serve_cached(run_id, work, user, state["planner"])
            except Exception as e:  # noqa: BLE001 - the answer event is out: end, never run again
                log.error("saved answer of %s: trace failed: %s", run_id, type(e).__name__)
                await abort_run(deps, run_id, "INTERNAL_ERROR")

        return finish

    @staticmethod
    async def _end_served(deps: Any, pool: Any, run_id: str) -> dict[str, Any]:
        """End a run whose answer event is out (served from a saved answer): completed, never run
        again."""
        try:
            try:
                await deps.firewall.end_run(run_id)
            except WardenError as e:
                if e.code != "RUN_ENDED":
                    raise
            done = await pool.fetchval(
                "UPDATE runs SET status = 'completed', error = NULL, ended_at = now(),"
                " queued_query = NULL WHERE id = $1 AND status = 'running' RETURNING id",
                run_id,
            )
            if done is None:
                raise RuntimeError("run no longer running")
            await deps.events.emit(run_id, "run_ended", decision="completed")
            return {"run_id": run_id, "status": "completed", "parts": []}
        except Exception as e:  # noqa: BLE001 - class only; the run ends failed
            log.error("saved answer of %s failed to end: %s", run_id, type(e).__name__)
            return await abort_run(deps, run_id, "INTERNAL_ERROR")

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
