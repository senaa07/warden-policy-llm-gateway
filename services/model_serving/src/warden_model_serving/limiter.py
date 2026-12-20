import asyncio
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
    """Per-model concurrency cap with a bounded wait queue (no leaked permits on cancel)."""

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
        self._sems: dict[str, asyncio.Semaphore] = {}
        self._waiting: dict[str, int] = {}

    def _depth(self, mid: str, delta: int) -> None:
        self._waiting[mid] = self._waiting.get(mid, 0) + delta
        if self._metrics:
            self._metrics.queue_depth.labels(mid).set(self._waiting[mid])

    @asynccontextmanager
    async def slot(self, m: ServedModel) -> AsyncIterator[float]:
        if m.id not in self._sems:
            self._sems[m.id] = asyncio.Semaphore(max(m.max_concurrency, self._floor))
        sem = self._sems[m.id]
        start = monotonic()
        if sem.locked():
            if self._waiting.get(m.id, 0) >= self._queue_max:
                raise ModelBusy()
            self._depth(m.id, 1)
            try:
                await asyncio.wait_for(sem.acquire(), self._timeout)
            except TimeoutError:
                if self._metrics:
                    self._metrics.queue_wait.labels(m.id).observe(monotonic() - start)
                raise ModelBusy("timed out waiting for the model") from None
            finally:
                self._depth(m.id, -1)
        else:
            await sem.acquire()
        waited = monotonic() - start
        if self._metrics:
            self._metrics.active.labels(m.id).inc()
        try:
            yield waited
        finally:
            if self._metrics:
                self._metrics.active.labels(m.id).dec()
            sem.release()
