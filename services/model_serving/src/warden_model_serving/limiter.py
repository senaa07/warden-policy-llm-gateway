import asyncio
from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from time import monotonic

from warden_common.errors import WardenError

from warden_model_serving.metrics import Metrics
from warden_model_serving.registry import ServedModel


class ModelBusy(WardenError):
    """503 MODEL_BUSY; the app adds `Retry-After: 1`."""

    def __init__(self, message: str = "model queue is full") -> None:
        super().__init__("MODEL_BUSY", message, 503)


class ModelLimiter:
    """Per-model concurrency cap with a bounded wait queue (no leaked permits on cancel). Urgent
    waiters go first; each kind in order of arrival."""

    def __init__(
        self,
        queue_max: int,
        queue_timeout_s: float,
        metrics: Metrics | None = None,
        measure_floor: int = 0,
    ) -> None:
        # measure_floor raises the cap of every model for a capacity measurement only (`make capacity`);
        # 0 (the default) changes nothing.
        self._floor = measure_floor
        self._queue_max = queue_max
        self._timeout = queue_timeout_s
        self._metrics = metrics
        self._busy: dict[str, int] = {}
        # model id -> (urgent, normal)
        self._queues: dict[
            str, tuple[deque[asyncio.Future[None]], deque[asyncio.Future[None]]]
        ] = {}
        self._waiting: dict[str, int] = {}

    def _depth(self, mid: str, delta: int) -> None:
        self._waiting[mid] = self._waiting.get(mid, 0) + delta
        if self._metrics:
            self._metrics.queue_depth.labels(mid).set(self._waiting[mid])

    def _release(self, mid: str) -> None:
        """Hand the slot to the next waiter, so a newcomer never overtakes the queue."""
        for q in self._queues.get(mid, ()):
            while q:
                fut = q.popleft()
                if not fut.done():  # done: timed out or cancelled
                    fut.set_result(None)
                    return
        self._busy[mid] -= 1

    async def _wait(self, mid: str, urgent: bool) -> None:
        fut: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self._queues.setdefault(mid, (deque(), deque()))[0 if urgent else 1].append(fut)
        try:
            await asyncio.wait_for(fut, self._timeout)
        except BaseException:
            if fut.done() and not fut.cancelled():  # granted just as we left: pass it on
                self._release(mid)
            raise

    @asynccontextmanager
    async def slot(self, m: ServedModel, urgent: bool = False) -> AsyncIterator[float]:
        start = monotonic()
        if self._busy.get(m.id, 0) >= max(m.max_concurrency, self._floor):
            if self._waiting.get(m.id, 0) >= self._queue_max:
                raise ModelBusy()
            self._depth(m.id, 1)
            try:
                await self._wait(m.id, urgent)
            except TimeoutError:
                if self._metrics:
                    self._metrics.queue_wait.labels(m.id).observe(monotonic() - start)
                raise ModelBusy("timed out waiting for the model") from None
            finally:
                self._depth(m.id, -1)
        else:
            self._busy[m.id] = self._busy.get(m.id, 0) + 1
        waited = monotonic() - start
        if self._metrics:
            self._metrics.active.labels(m.id).inc()
        try:
            yield waited
        finally:
            if self._metrics:
                self._metrics.active.labels(m.id).dec()
            self._release(m.id)
