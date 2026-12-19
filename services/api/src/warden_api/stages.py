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
from collections.abc import Awaitable, Callable
from typing import Any

from warden_api.broker import Broker, Msg
from warden_api.run_steps import Claim, RunSteps

log = logging.getLogger(__name__)

Handler = Callable[[Claim], Awaitable[str | None]]
Clock = Callable[[], float]
HALVE_EVERY_S = 5.0
RAISE_AFTER_S = 30.0
WINDOW_S = 300.0
RECONCILE_S = 5.0


class Busy(Exception):
    """The model server is busy: the step goes back at once and the limit is halved."""


class Limit:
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
    """`total` shared slots. A free slot goes to the first stage in `order` that has a waiter; after
    3 grants in a row to one stage, another waiting stage gets the next one."""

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
        names = [s for s in self.order if self._waiters.get(s)]
        return names + [s for s, q in self._waiters.items() if q and s not in self.order]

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
    ) -> None:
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
        self._inflight[msg.stage] += 1
        t = asyncio.create_task(self._one(msg))
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)

    async def _reconciler(self) -> None:
        while not self._stopping:
            try:
                for s in await self.steps.unpublished():
                    await self.broker.publish(s.stage, s.run_id, s.seq)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                log.warning("reconcile: %s", type(e).__name__)
            await asyncio.sleep(self._reconcile_s)

    async def reconcile(self) -> int:
        """Publish steps nobody has a message for (a crash between finish and publish, a flush)."""
        rows = await self.steps.unpublished()
        for s in rows:
            await self.broker.publish(s.stage, s.run_id, s.seq)
        return len(rows)

    async def _one(self, msg: Msg) -> None:
        stage, claim, lost = msg.stage, None, asyncio.Event()
        try:
            await self.budget.acquire(stage)
            try:
                claim = await self.steps.claim(msg.run_id, msg.seq)
                if claim is None:
                    if await self.steps.exhausted(msg.run_id, msg.seq):
                        self._dead[stage] += 1
                        await self.broker.dead(stage, msg.run_id, msg.seq, "STEP_FAILED")
                        await self.end_run(msg.run_id, "STEP_FAILED")
                    await self.broker.ack(msg)
                    return
                await self._work(msg, claim, lost)
            finally:
                self.budget.release()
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
            self._changed.set()

    async def _work(self, msg: Msg, claim: Claim, lost: asyncio.Event) -> None:
        stage = msg.stage
        span = [self._clock(), float("inf")]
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
            await self._give_back(msg, claim)
            return
        except Exception as e:  # noqa: BLE001
            log.warning("step %s/%s handler: %s", claim.run_id, claim.seq, type(e).__name__)
            await self.broker.ack(msg)
            return
        finally:
            renewer.cancel()
            span[1] = self._clock()
            self._working[stage] -= 1
        done = await self.steps.finish(claim, nxt)
        if done:
            assert nxt is not None
            await self.broker.publish(nxt, claim.run_id, done)
        self.limits[stage].ok()
        await self.broker.ack(msg)

    async def _renew(self, claim: Claim, handler: asyncio.Future[Any], lost: asyncio.Event) -> None:
        while True:
            await asyncio.sleep(self.steps.lease_s / 3)
            try:
                ok = await self.steps.renew(claim)
            except Exception as e:  # noqa: BLE001 - try again before the lease ends
                log.warning("renew %s/%s: %s", claim.run_id, claim.seq, type(e).__name__)
                continue
            if not ok:
                lost.set()
                handler.cancel()
                return

    async def _give_back(self, msg: Msg, claim: Claim) -> None:
        if await self.steps.retry(claim):
            await self.broker.publish(msg.stage, claim.run_id, claim.seq)
        await self.broker.ack(msg)

    async def stop(self, timeout_s: float = 10) -> None:
        """Stop reading, wait for running handlers, then cancel the rest and give their steps back."""
        self._stopping = True
        for t in self._loops:
            t.cancel()
        await asyncio.gather(*self._loops, return_exceptions=True)
        running = set(self._tasks)
        if running:
            _, pending = await asyncio.wait(running, timeout=timeout_s)
            for t in pending:
                t.cancel()
            await asyncio.gather(*pending, return_exceptions=True)

    async def stats(self) -> dict[str, dict[str, Any]]:
        now = self._clock()
        out: dict[str, dict[str, Any]] = {}
        for stage, limit in self.limits.items():
            if stage not in self.handlers:
                continue
            spans = self._spans[stage]
            while spans and spans[0][1] < now - WINDOW_S:
                spans.popleft()
            busy = sum(min(e, now) - max(s, now - WINDOW_S) for s, e in spans)
            d = await self.broker.depth(stage)
            out[stage] = {
                "waiting": d["waiting"],
                "working": self._working[stage],
                "limit": limit.current,
                "configured": limit.configured,
                "utilisation": busy / (limit.current * WINDOW_S),
                "oldest_wait_ms": d["oldest_age_ms"],
                "retries": self._retries[stage],
                "dead": self._dead[stage],
            }
        return out
