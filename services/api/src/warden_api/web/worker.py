"""Background execution of web runs, in this process, with bounded concurrency.

`POST /api/v1/runs` records the run (`WardenRuns.prepare`, source 'web') and hands the graph to the
worker, so the request returns the run id at once. A run that has not started yet waits for a free
slot; nothing is persisted for it beyond its `runs` row, so a restart ends it RUN_INTERRUPTED (the
startup sweep, `approval_watch.fail_orphans`).
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from warden_api.graph import abort_run
from warden_api.runs import WardenRuns
from warden_api.web.admin_platform import read_chat_planner
from warden_api.web.sessions import SessionUser

log = logging.getLogger(__name__)

DEFAULT_CONCURRENCY = 4


class RunWorker:
    def __init__(self, concurrency: int = DEFAULT_CONCURRENCY) -> None:
        if concurrency < 1:
            raise ValueError("concurrency must be at least 1")
        self._slots = asyncio.Semaphore(concurrency)
        self._tasks: set[asyncio.Task[None]] = set()

    def submit(
        self,
        run_id: str,
        coro_factory: Callable[[], Awaitable[Any]],
        on_failure: Callable[[str], Awaitable[Any]] | None = None,
    ) -> None:
        """Run `coro_factory()` when a slot is free. `on_failure(code)` runs when it raises
        (INTERNAL_ERROR) or when the run is cancelled before it started (RUN_INTERRUPTED): the run
        row must never stay `running`."""
        task = asyncio.create_task(self._run(run_id, coro_factory, on_failure))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _run(
        self,
        run_id: str,
        factory: Callable[[], Awaitable[Any]],
        on_failure: Callable[[str], Awaitable[Any]] | None,
    ) -> None:
        started = False
        try:
            async with self._slots:
                started = True
                await factory()
        except asyncio.CancelledError:
            if not started and on_failure is not None:  # never ran: nobody else will end it
                await self._failed(run_id, on_failure, "RUN_INTERRUPTED", shield=True)
            raise
        except Exception as e:  # noqa: BLE001 - only the class is logged
            log.error("web run %s failed outside the graph: %s", run_id, type(e).__name__)
            if on_failure is not None:
                await self._failed(run_id, on_failure, "INTERNAL_ERROR")

    @staticmethod
    async def _failed(
        run_id: str, on_failure: Callable[[str], Awaitable[Any]], code: str, shield: bool = False
    ) -> None:
        try:
            call = on_failure(code)
            await (asyncio.shield(call) if shield else call)
        except Exception as e:  # noqa: BLE001 - nothing awaits the task: log the class only
            log.error("ending web run %s failed: %s", run_id, type(e).__name__)

    def active(self) -> int:
        return sum(1 for t in self._tasks if not t.done())

    async def close(self) -> None:
        tasks = list(self._tasks)
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


class WebRuns:
    """`start_web_run`: record a run for the session user and run it in the background."""

    def __init__(self, service: WardenRuns, worker: RunWorker) -> None:
        self.service = service
        self.worker = worker

    async def start_web_run(self, user: SessionUser, query: str) -> str:
        """Returns the run id as soon as the run is recorded; refusals (SKILLS_INVALID, no usable
        bundle) raise before anything exists. The user comes from the session, nothing else."""
        # the admin's chat_planner setting; anything but "claude" is local (fail closed)
        planner = await read_chat_planner(await self.service.pool())
        run_id, state, rt = await self.service.prepare(
            user.principal_id, query, planner, source="web"
        )

        async def ended(code: str) -> None:
            # a run that already ended (its trace says so too) is never overwritten
            pool = await self.service.pool()
            if await pool.fetchval("SELECT ended_at IS NULL FROM runs WHERE id = $1", run_id):
                await abort_run(rt.deps, run_id, code)

        self.worker.submit(run_id, lambda: self.service.execute(run_id, state, rt), ended)
        return run_id
