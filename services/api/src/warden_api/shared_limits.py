"""What the api copies share through Redis: how many runs may be in flight, and the model slots.

`Replicas`: each copy registers its own capacity with an expiry; the total is the sum over the live
copies. `SharedSlots`: at most `total` holders across all copies, each with a lease, so a copy that
dies frees its slot by itself. Both use the Redis server's clock. Keys and members hold random ids
and counts only.
"""

import asyncio
import contextlib
import logging
import random
import time
import uuid
from collections.abc import AsyncIterator
from typing import Any

from redis.exceptions import RedisError

log = logging.getLogger(__name__)

# KEYS[1] sorted set, ARGV[1] member, ARGV[2] ttl ms. Score = when the member expires.
_NOW = "local t = redis.call('TIME') local now = t[1] * 1000 + math.floor(t[2] / 1000) "
_PUT = (
    "redis.call('ZADD', KEYS[1], now + ARGV[2], ARGV[1]) redis.call('PEXPIRE', KEYS[1], ARGV[2]) "
)
_DROP = "redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now) "
_REGISTER = _NOW + _DROP + _PUT + "return redis.call('ZRANGE', KEYS[1], 0, -1)"
_RENEW = _NOW + _PUT
# ARGV[3] how many holders there may be
_TAKE = (
    _NOW
    + _DROP
    + "if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[3]) then return 0 end "
    + _PUT
    + "return 1"
)


class Replicas:
    """`total()` is the last value read by `run`; this copy's own capacity when Redis cannot be read
    or the value is older than the expiry (a dead copy is never counted for long)."""

    def __init__(
        self,
        redis: Any,
        own: int,
        every_s: float = 5.0,
        ttl_s: float = 15.0,
        key: str = "warden:api:copies",
    ) -> None:
        self._r, self.own, self.key = redis, own, key
        self.every_s, self.ttl_s = every_s, ttl_s
        self._member = f"{uuid.uuid4().hex}:{own}"
        self._total = own
        self._read_at = float("-inf")

    def total(self) -> int:
        return self._total if time.monotonic() - self._read_at < self.ttl_s else self.own

    async def refresh(self) -> None:
        """Register (or renew) this copy and read the live ones."""
        at = time.monotonic()
        try:
            members = await asyncio.wait_for(
                self._r.eval(_REGISTER, 1, self.key, self._member, int(self.ttl_s * 1000)),
                self.every_s,
            )
        except (RedisError, OSError, TimeoutError) as e:
            log.warning("copies not read: %s", type(e).__name__)
            self._read_at = float("-inf")
            return
        sizes = (m.decode() if isinstance(m, bytes) else m for m in members)
        self._total = sum(int(m.rsplit(":", 1)[1]) for m in sizes)
        self._read_at = at

    async def run(self) -> None:
        while True:
            await self.refresh()
            await asyncio.sleep(self.every_s)

    async def leave(self) -> None:
        try:
            await self._r.zrem(self.key, self._member)
        except (RedisError, OSError) as e:  # the expiry removes it
            log.warning("copy not removed: %s", type(e).__name__)


class SharedSlots:
    def __init__(
        self,
        redis: Any,
        lease_s: float = 30.0,
        poll_s: float = 0.2,
        max_backoff_s: float = 5.0,
        key: str = "warden:model:slots",
    ) -> None:
        self._r, self.key = redis, key
        self.lease_s, self.poll_s, self.max_backoff_s = lease_s, poll_s, max_backoff_s

    @contextlib.asynccontextmanager
    async def hold(self, total: int) -> AsyncIterator[None]:
        """Wait for one of `total` slots, keep its lease alive inside the block, give it back."""
        holder, renewer = uuid.uuid4().hex, None
        try:
            await self._take(holder, total)
            renewer = asyncio.create_task(self._renew(holder))
            yield
        finally:
            if renewer is not None:
                renewer.cancel()
            # also when cancelled while taking: the script may have run already
            await asyncio.shield(self._release(holder))

    async def _take(self, holder: str, total: int) -> None:
        """Never returns without a slot. The sleep comes before every try, so a copy with a backlog
        does not get its own freed slot back ahead of a copy that is waiting."""
        wait = self.poll_s
        while True:
            await asyncio.sleep(random.uniform(0, wait))
            try:
                if await self._r.eval(_TAKE, 1, self.key, holder, int(self.lease_s * 1000), total):
                    return
                wait = self.poll_s
            except (RedisError, OSError) as e:
                log.warning("model slot not taken: %s", type(e).__name__)
                wait = min(self.max_backoff_s, wait * 2)

    async def _renew(self, holder: str) -> None:
        """A failed renewal does not stop the work. The next one puts the holder back even if it
        expired meanwhile: it is still at work, so it must count."""
        while True:
            await asyncio.sleep(self.lease_s / 3)
            try:
                await self._r.eval(_RENEW, 1, self.key, holder, int(self.lease_s * 1000))
            except (RedisError, OSError) as e:
                log.warning("model slot not renewed: %s", type(e).__name__)

    async def _release(self, holder: str) -> None:
        try:
            await self._r.zrem(self.key, holder)
        except (RedisError, OSError) as e:  # the lease frees it
            log.warning("model slot not released: %s", type(e).__name__)
