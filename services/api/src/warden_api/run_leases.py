"""Who is executing a run in process (service runs, and a resume without a broker).

The broker's runs own a `run_steps` row. An in-process execution has none, so its copy holds a short
lived Redis key for the run and renews it: the orphan sweep of every copy leaves such a run alone,
and a second in-process execution of it cannot start. The key holds its holder's id: only the holder
renews or deletes it. A copy that dies stops renewing and the key expires.
"""

import asyncio
import logging
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

from warden_common.errors import WardenError

log = logging.getLogger(__name__)

LEASE_TTL_S = 30.0  # renewed every third of this

# KEYS: key   ARGV: holder, ttl ms. A key lost meanwhile (Redis was down) is taken again.
_RENEW = """
local v = redis.call('GET', KEYS[1])
if v == false or v == ARGV[1] then redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2]) return 1 end
return 0
"""
_RELEASE = """
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0
"""


def _key(run_id: str) -> str:
    return f"warden:runlive:{run_id}"


class Lease:
    def __init__(self, leases: "RunLeases", run_id: str, holder: str) -> None:
        self._leases, self._run_id, self._holder = leases, run_id, holder
        self._task = asyncio.create_task(self._beat())

    async def _beat(self) -> None:
        while True:
            await asyncio.sleep(self._leases.ttl_s / 3)
            try:
                await self._leases.renew(self._run_id, self._holder)
            except Exception as e:  # noqa: BLE001 - again next beat
                log.warning("lease of %s not renewed: %s", self._run_id, type(e).__name__)

    async def release(self) -> None:
        self._task.cancel()
        await asyncio.gather(self._task, return_exceptions=True)
        try:
            await self._leases.delete(self._run_id, self._holder)
        except Exception as e:  # noqa: BLE001 - it expires
            log.warning("lease of %s not released: %s", self._run_id, type(e).__name__)


class RunLeases:
    """The leases of one process without Redis (tests, the eval harness)."""

    ttl_s = LEASE_TTL_S

    def __init__(self) -> None:
        self._held: dict[str, str] = {}

    async def take(self, run_id: str, holder: str) -> bool:
        return self._held.setdefault(run_id, holder) == holder

    async def renew(self, run_id: str, holder: str) -> None:
        pass

    async def delete(self, run_id: str, holder: str) -> None:
        if self._held.get(run_id) == holder:
            del self._held[run_id]

    async def alive(self, run_ids: list[str]) -> set[str]:
        """Which of these runs somebody executes. Raises when that cannot be read."""
        return {r for r in run_ids if r in self._held}

    async def acquire(self, run_id: str, *, required: bool) -> Lease:
        """RUN_BUSY when another execution holds the run. When that cannot be known (Redis down):
        `required` refuses; otherwise (the first execution of a new run) it goes on and the beat
        takes the key once Redis is back."""
        holder = uuid.uuid4().hex
        try:
            mine = await self.take(run_id, holder)
        except Exception as e:
            log.warning("lease of %s not taken: %s", run_id, type(e).__name__)
            if required:
                raise WardenError(
                    "SERVICE_STARTING", "the run cannot be resumed now; try again shortly", 503
                ) from e
            return Lease(self, run_id, holder)
        if not mine:
            raise WardenError("RUN_BUSY", "the run is already being executed", 409)
        return Lease(self, run_id, holder)

    @asynccontextmanager
    async def hold(self, run_id: str, *, required: bool) -> AsyncIterator[None]:
        lease = await self.acquire(run_id, required=required)
        try:
            yield
        finally:
            await asyncio.shield(lease.release())


class RedisRunLeases(RunLeases):
    def __init__(self, connect: Callable[[], Any], ttl_s: float = LEASE_TTL_S) -> None:
        self._connect, self.ttl_s = connect, ttl_s
        self._client: Any = None

    @property
    def _r(self) -> Any:
        if self._client is None:  # on first use: a bad url is a failed read, not a failed start
            self._client = self._connect()
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()

    async def take(self, run_id: str, holder: str) -> bool:
        return bool(await self._r.set(_key(run_id), holder, nx=True, px=int(self.ttl_s * 1000)))

    async def renew(self, run_id: str, holder: str) -> None:
        await self._r.eval(_RENEW, 1, _key(run_id), holder, int(self.ttl_s * 1000))

    async def delete(self, run_id: str, holder: str) -> None:
        await self._r.eval(_RELEASE, 1, _key(run_id), holder)

    async def alive(self, run_ids: list[str]) -> set[str]:
        if not run_ids:
            return set()
        got = await self._r.mget([_key(r) for r in run_ids])
        return {r for r, v in zip(run_ids, got, strict=True) if v is not None}
