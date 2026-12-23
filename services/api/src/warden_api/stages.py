"""Stage workers: limits, a shared budget, and the runner that joins the broker and the run steps.

`Limit` is how many steps of one stage run at once (halved when the model server is busy, raised
again slowly). `Budget` shares the slots of one model server between stages without starvation.
`StageRunner` reads hints from the broker, asks `RunSteps.claim` for the right to work, keeps the
lease alive while the handler runs, and moves the run on in one transaction (`finish`). Logs hold
exception classes and ids only.
"""

import asyncio
import contextlib
import logging
import time
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

from warden_api.broker import Broker, Msg
from warden_api.run_steps import Claim, RunSteps
from warden_api.shared_limits import SharedSlots

log = logging.getLogger(__name__)

Handler = Callable[[Claim], Awaitable[str | None]]
Clock = Callable[[], float]
HALVE_EVERY_S = 5.0
RAISE_AFTER_S = 30.0
WINDOW_S = 300.0
RECONCILE_S = 5.0
SWEEP_S = 60.0  # how often the rows of ended runs that are still there are looked for


class Busy(Exception):
    """The model server is busy: the step goes back at once and the limit is halved."""


class Limit:
    """Per api copy, not shared: every copy hears the model server's busy answer itself."""

    def __init__(self, configured: int, clock: Clock = time.monotonic) -> None:
        self.configured = max(1, configured)
        self.current = self.configured
        self._clock = clock
        self._last_halve = float("-inf")
        self._last_change = float("-inf")  # the last busy or raise

    def busy(self) -> None:
        now = self._clock()
        self._last_change = now
        if now - self._last_halve >= HALVE_EVERY_S:
            self._last_halve = now
            self.current = max(1, self.current // 2)

    def ok(self) -> None:
        now = self._clock()
        if self.current < self.configured and now - self._last_change >= RAISE_AFTER_S:
            self.current += 1
            self._last_change = now

    def set(self, n: int) -> None:
        self.configured = max(1, n)
        self.current = min(self.current, self.configured)


class Budget:
    """`total` slots of this copy (`SharedSlots` holds the same total across copies). A free slot goes
    to the first stage in `order` that has a waiter; after 3 grants in a row to one stage, another
    waiting stage gets the next one."""

    def __init__(self, total: int, order: tuple[str, ...] = ("extract", "plan")) -> None:
        self.total = total
        self.order = list(order)
        self.in_use = 0
        self._waiters: dict[str, deque[asyncio.Future[None]]] = {}
        self._last: str | None = None
        self._streak = 0

    def _waiting(self) -> list[str]:
        for q in self._waiters.values():
            while q and q[0].done():  # cancelled waiters
                q.popleft()
        return [s for s in self.order if self._waiters.get(s)]

    def covers(self, stage: str) -> bool:
        """Only the stages named in `order` share the slots; any other stage never waits here."""
        return stage in self.order

    def _grant(self) -> None:
        while self.in_use < self.total:
            waiting = self._waiting()
            if not waiting:
                return
            pick = waiting[0]
            if pick == self._last and self._streak >= 3 and len(waiting) > 1:
                pick = waiting[1]
            self._streak = self._streak + 1 if pick == self._last else 1
            self._last = pick
            self.in_use += 1
            self._waiters[pick].popleft().set_result(None)

    async def acquire(self, stage: str) -> None:
        if not self.covers(stage):
            raise ValueError("stage is not part of this budget")
        fut: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self._waiters.setdefault(stage, deque()).append(fut)
        self._grant()
        try:
            await fut
        except asyncio.CancelledError:
            if fut.done() and not fut.cancelled():
                self.release()  # granted just as we were cancelled: give the slot back
            raise

    def release(self) -> None:
        self.in_use -= 1
        self._grant()


class StageRunner:
    def __init__(
        self,
        broker: Broker,
        steps: RunSteps,
        handlers: dict[str, Handler],
        limits: dict[str, Limit],
        budget: Budget,
        end_run: Callable[[str, str], Awaitable[None]],
        clock: Clock = time.monotonic,
        reconcile_s: float = RECONCILE_S,
        busy_backoff_s: tuple[float, float] = (1.0, 15.0),
        slots: SharedSlots | None = None,
    ) -> None:
        self.slots = slots
        self._queued: set[asyncio.Task[Any]] = set()  # waiting for a model slot, nothing claimed
        self._busy_backoff = busy_backoff_s
        self._delay: dict[tuple[str, int], float] = {}
        self._delayed: set[asyncio.Task[None]] = set()
        self._active: set[tuple[str, int]] = set()
        self._started = clock()
        self._reconcile_s = reconcile_s
        self.broker, self.steps, self.handlers = broker, steps, handlers
        self.limits, self.budget, self.end_run, self._clock = limits, budget, end_run, clock
        self._inflight = dict.fromkeys(handlers, 0)
        self._working = dict.fromkeys(handlers, 0)
        self._retries = dict.fromkeys(handlers, 0)
        self._dead = dict.fromkeys(handlers, 0)
        self._spans: dict[str, deque[list[float]]] = {s: deque() for s in handlers}
        self._tasks: set[asyncio.Task[None]] = set()
        self._loops: list[asyncio.Task[None]] = []
        self._changed = asyncio.Event()
        self._stopping = False

    def start(self) -> None:
        self._loops = [asyncio.create_task(self._reader(s)) for s in self.handlers]
        self._loops.append(asyncio.create_task(self._reconciler()))

    async def _reader(self, stage: str) -> None:
        last_stale = 0.0
        while not self._stopping:
            try:
                free = self.limits[stage].current - self._inflight[stage]
                if free <= 0:
                    self._changed.clear()
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(self._changed.wait(), 0.5)
                    continue
                msgs = await self.broker.read(stage, free, block_ms=300)
                if self._clock() - last_stale >= max(self.steps.lease_s, 0.2):
                    last_stale = self._clock()
                    msgs += await self.broker.stale(
                        stage, int(self.steps.lease_s * 1000), max(1, free - len(msgs))
                    )
                for m in msgs:
                    self._spawn(m)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - Redis or Postgres down: back off and go on
                log.warning("stage %s reader: %s", stage, type(e).__name__)
                await asyncio.sleep(0.5)

    def _spawn(self, msg: Msg) -> None:
        if (msg.run_id, msg.seq) in self._active:
            return  # our own message again (XAUTOCLAIM): the task that has it will acknowledge it
        self._active.add((msg.run_id, msg.seq))
        self._inflight[msg.stage] += 1
        t = asyncio.create_task(self._one(msg))
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)

    async def _reconciler(self) -> None:
        last_sweep = float("-inf")
        while not self._stopping:
            try:
                await self.reconcile()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                log.warning("reconcile: %s", type(e).__name__)
            if self._clock() - last_sweep >= SWEEP_S:
                last_sweep = self._clock()
                try:
                    await self.steps.sweep()
                except asyncio.CancelledError:
                    raise
                except Exception as e:  # noqa: BLE001
                    log.warning("cleanup sweep: %s", type(e).__name__)
            await asyncio.sleep(self._reconcile_s)

    async def reconcile(self) -> int:
        """Publish steps nobody has a message for (a crash between finish and publish, a flush), and
        end the runs of dead steps whose `end_run` never finished. Ready rows of a stage whose stream
        already holds at least as many waiting entries as it has ready rows are left alone.
        Returns how many messages were published. `end_run` may be called twice for one run."""
        rows = await self.steps.unpublished()
        ready = await self.steps.ready_counts() if rows else {}
        waiting: dict[str, int] = {}
        n = 0
        for s in rows:
            if s.status == "ready":
                if s.stage not in waiting:
                    waiting[s.stage] = (await self.broker.depth(s.stage))["waiting"]
                if waiting[s.stage] >= ready.get(s.stage, 0):
                    continue
            await self.broker.publish(s.stage, s.run_id, s.seq)
            n += 1
        for run_id in await self.steps.overdue():  # over its time: ends, picked up or not
            await self.end_run(run_id, "RUN_TIMEOUT")
            if await self.steps.run_ended(run_id):  # abort_run swallows a database error: then wait
                await self.steps.end_all(run_id)
                await self.steps.forget(run_id)
        for d in await self.steps.dead_unended():
            await self.end_run(d.run_id, "STEP_FAILED")
            if await self.steps.run_ended(d.run_id):
                await self.steps.mark_ended(d.run_id, d.seq)
                await self.steps.forget(d.run_id)
        return n

    async def _one(self, msg: Msg) -> None:
        stage, claim, lost = msg.stage, None, asyncio.Event()
        try:
            async with self._model_slot(stage):
                claim = await self.steps.claim(msg.run_id, msg.seq)
                if claim is None:
                    self._delay.pop((msg.run_id, msg.seq), None)  # nothing left to wait for
                    if await self.steps.exhausted(msg.run_id, msg.seq):
                        self._dead[stage] += 1
                        await self.broker.dead(stage, msg.run_id, msg.seq, "STEP_FAILED")
                        await self.end_run(msg.run_id, "STEP_FAILED")
                        if await self.steps.run_ended(msg.run_id):
                            await self.steps.mark_ended(msg.run_id, msg.seq)
                            await self.steps.forget(msg.run_id)
                    await self.broker.ack(msg)
                    return
                await self._work(msg, claim, lost)
        except asyncio.CancelledError:
            if claim is not None and not lost.is_set():
                await asyncio.shield(self._give_back(msg, claim))
            raise
        except Exception as e:  # noqa: BLE001 - the row waits for its lease; the reconciler retries
            log.warning("step %s/%s: %s", msg.run_id, msg.seq, type(e).__name__)
            with contextlib.suppress(Exception):
                await self.broker.ack(msg)
        finally:
            self._inflight[stage] -= 1
            self._active.discard((msg.run_id, msg.seq))
            self._changed.set()

    @contextlib.asynccontextmanager
    async def _model_slot(self, stage: str) -> AsyncIterator[None]:
        """For a stage in the budget: this copy's slot (the order), then one shared by all copies."""
        if not self.budget.covers(stage):
            yield
            return
        task = asyncio.current_task()
        assert task is not None
        self._queued.add(task)
        try:
            await self.budget.acquire(stage)
            try:
                async with (
                    self.slots.hold(self.budget.total) if self.slots else contextlib.nullcontext()
                ):
                    self._queued.discard(task)
                    yield
            finally:
                self.budget.release()
        finally:
            self._queued.discard(task)

    async def _work(self, msg: Msg, claim: Claim, lost: asyncio.Event) -> None:
        stage = msg.stage
        span = [self._clock(), float("inf")]
        self._trim_spans(stage, span[0])
        self._spans[stage].append(span)
        self._working[stage] += 1
        handler: asyncio.Future[str | None] = asyncio.ensure_future(self.handlers[stage](claim))
        renewer = asyncio.create_task(self._renew(claim, handler, lost))
        try:
            nxt = await handler
        except asyncio.CancelledError:
            if lost.is_set():  # the lease was taken: write nothing
                await self.broker.ack(msg)
                return
            handler.cancel()
            raise
        except Busy:
            self._retries[stage] += 1
            self.limits[stage].busy()
            if await self.steps.retry(
                claim, give_back=True
            ):  # `ready` again; the new message comes after a wait
                self._publish_later(msg.stage, claim.run_id, claim.seq)
            await self.broker.ack(msg)
            return
        except Exception as e:  # noqa: BLE001
            log.warning("step %s/%s handler: %s", claim.run_id, claim.seq, type(e).__name__)
            await self.broker.ack(msg)
            return
        finally:
            renewer.cancel()
            span[1] = self._clock()
            self._working[stage] -= 1
        self._delay.pop((claim.run_id, claim.seq), None)
        done = await self.steps.finish(claim, nxt)
        if done:
            assert nxt is not None
            await self.broker.publish(nxt, claim.run_id, done)
        self.limits[stage].ok()
        await self.broker.ack(msg)
        if nxt is None:  # ended, or paused: then nothing is deleted
            await self.steps.forget(claim.run_id)

    async def _renew(self, claim: Claim, handler: asyncio.Future[Any], lost: asyncio.Event) -> None:
        last_ok = time.monotonic()
        while True:
            await asyncio.sleep(self.steps.lease_s / 3)
            try:
                ok = await self.steps.renew(claim)
            except Exception as e:  # noqa: BLE001 - try again before the lease ends
                log.warning("renew %s/%s: %s", claim.run_id, claim.seq, type(e).__name__)
                if time.monotonic() - last_ok >= self.steps.lease_s:  # the lease is over unseen
                    lost.set()
                    handler.cancel()
                    return
                continue
            last_ok = time.monotonic()
            if not ok:
                lost.set()
                handler.cancel()
                return

    def _publish_later(self, stage: str, run_id: str, seq: int) -> None:
        """1 s, doubling up to 15 s per step; holds no slot and no budget. A crash meanwhile loses
        nothing: the row is `ready` and the reconciler publishes it."""
        first, top = self._busy_backoff
        delay = self._delay[(run_id, seq)] = min(top, self._delay.get((run_id, seq), first / 2) * 2)

        async def later() -> None:
            await asyncio.sleep(delay)
            await self.broker.publish(stage, run_id, seq)

        t = asyncio.create_task(later())
        self._delayed.add(t)
        t.add_done_callback(self._delayed.discard)

    async def _give_back(self, msg: Msg, claim: Claim) -> None:
        if await self.steps.retry(claim):
            await self.broker.publish(msg.stage, claim.run_id, claim.seq)
        await self.broker.ack(msg)

    async def stop(self, timeout_s: float = 10) -> None:
        """Stop reading, wait for running handlers, then cancel the rest and give their steps back.
        A step still waiting for a model slot is dropped at once: it was never claimed."""
        self._stopping = True
        for t in [*self._loops, *self._delayed, *self._queued]:
            t.cancel()
        await asyncio.gather(*self._loops, *self._delayed, return_exceptions=True)
        running = set(self._tasks)
        if running:
            _, pending = await asyncio.wait(running, timeout=timeout_s)
            for t in pending:
                t.cancel()
            await asyncio.gather(*pending, return_exceptions=True)

    def kill(self) -> None:
        """Stop at once, from sync code (a restart in a test, or a process that is going away): every
        loop and running step is cancelled; a step given back is picked up again after its lease."""
        self._stopping = True
        for t in [*self._loops, *self._delayed, *self._tasks]:
            t.cancel()

    def _trim_spans(self, stage: str, now: float) -> "deque[list[float]]":
        """Drop the spans that ended before the window `stats` looks at."""
        spans = self._spans[stage]
        while spans and spans[0][1] < now - WINDOW_S:
            spans.popleft()
        return spans

    async def stats(self) -> dict[str, dict[str, Any]]:
        now = self._clock()
        out: dict[str, dict[str, Any]] = {}
        window = max(1e-3, min(WINDOW_S, now - self._started))
        for stage, limit in self.limits.items():
            if stage not in self.handlers:
                continue
            spans = self._trim_spans(stage, now)
            busy = sum(min(e, now) - max(s, now - window) for s, e in spans)
            d = await self.broker.depth(stage)
            out[stage] = {
                "waiting": d["waiting"],
                "working": self._working[stage],
                "limit": limit.current,
                "configured": limit.configured,
                "utilisation": busy / (limit.current * window),
                "oldest_wait_ms": d["oldest_age_ms"],
                "retries": self._retries[stage],
                "dead": self._dead[stage],
            }
        return out
