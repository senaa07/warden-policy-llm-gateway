"""The api's cache Redis client, its change-queue worker and the sealing of cached values.

Spec: docs/superpowers/specs/2026-12-19-redis-cache-and-queue-design.md, sections 3, 4 and 9.

Postgres is the truth. Triggers fill `cache_outbox`; `OutboxWorker` turns those rows into `INCR`s of
`gen:<topic>` in the cache Redis. An entry stores the generation of every topic it depends on and is
a hit only while all of them still match and the `cache:live` heartbeat exists. Every cache error is
a miss: nothing here raises to a caller of Cache (an unknown topic is logged and treated as a miss
too). Never logged: keys, values, questions or answers; only exception classes.
"""

import asyncio
import logging
import os
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import asyncpg
import redis.asyncio as aioredis
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

log = logging.getLogger(__name__)

TOPICS: frozenset[str] = frozenset({"org", "documents", "policy", "tools", "models", "sessions"})
LIVE_KEY = "cache:live"
LIVE_TTL_S = 15
LOCK_KEY = 7264302  # advisory lock of the outbox worker (7264301 is the migration runner's)
CHANNEL = "warden_cache"
BATCH = 1000
TIMEOUT_S = 0.25  # a hung cache must not slow a request

MAIN_CONNECT_TIMEOUT_S = 3.0
MAIN_READ_TIMEOUT_S = (
    10.0  # above every wait done on purpose: BLPOP of 2 s; the event stream passes its own
)


def main_redis(url: str, read_timeout_s: float = MAIN_READ_TIMEOUT_S) -> Any:
    """A client of the MAIN Redis (queue, run window, sessions' throttle, run events). A hung server
    must end a call with an error instead of holding a request or a worker forever. Waits done on
    purpose are shorter than the read timeout (the queue's BLPOP) or give their own (the event
    stream's `get_message(timeout=...)`, which overrides it)."""
    return aioredis.from_url(
        url, socket_connect_timeout=MAIN_CONNECT_TIMEOUT_S, socket_timeout=read_timeout_s
    )


# KEYS: entry, live, gen:<topic>...   ARGV: ttl, payload, expected generation...
# Writes only when the heartbeat exists and every generation is still the one the run captured.
_PUT = """
if redis.call('EXISTS', KEYS[2]) == 0 then return 0 end
for i = 3, #KEYS do
  if redis.call('GET', KEYS[i]) ~= ARGV[i] then return 0 end
end
redis.call('SET', KEYS[1], ARGV[2], 'EX', tonumber(ARGV[1]))
return 1
"""

# KEYS: gen:<topic>...   ARGV: a fresh random generation per key.
# INCR an existing generation; a missing one (after a flush or restart) gets the random value, never 1,
# so an old generation number can never come back.
_BUMP = """
for i = 1, #KEYS do
  if redis.call('EXISTS', KEYS[i]) == 1 then redis.call('INCR', KEYS[i])
  else redis.call('SET', KEYS[i], ARGV[i]) end
end
return 1
"""


def _fresh() -> int:
    return int.from_bytes(os.urandom(6), "big")  # 48 bits


def _topics(topics: Iterable[str]) -> list[str] | None:
    """The sorted distinct topics, or None (logged) when one does not exist: a bug in the caller,
    which on a request path must be a miss, not an error."""
    ts = sorted(set(topics))
    if any(t not in TOPICS for t in ts):
        log.error("cache called with an unknown topic")
        return None
    return ts


@dataclass(frozen=True)
class Snapshot:
    """The generations of some topics, read together with the heartbeat before a run reads data."""

    topics: tuple[str, ...]
    gens: tuple[bytes, ...]

    def header(self) -> bytes:
        return b",".join(t.encode() + b"=" + g for t, g in zip(self.topics, self.gens, strict=True))


class Cache:
    """Client of cache-redis. An empty url means caching is off: every call is a miss."""

    def __init__(self, url: str, password: str = "") -> None:
        """`password` is passed apart from the url so that it needs no URL escaping. A url that does
        not parse turns caching off with one error log (class only, never the value)."""
        self._r: Any = None
        if url:
            try:
                self._r = aioredis.from_url(
                    url,
                    password=password or None,
                    socket_connect_timeout=TIMEOUT_S,
                    socket_timeout=TIMEOUT_S,
                )
            except Exception as e:  # noqa: BLE001 - a bad setting must not stop the api
                log.error("CACHE_REDIS_URL is not usable, caching is off: %s", type(e).__name__)
        self._put = self._r.register_script(_PUT) if self._r is not None else None
        self._bump = self._r.register_script(_BUMP) if self._r is not None else None
        self._hits = 0
        self._misses = 0
        self.answer_hits = 0  # saved answers served / not served, counted where the lookup decides
        self.answer_misses = 0
        self.answer_similar = 0  # of the hits: served through a reworded question

    @property
    def enabled(self) -> bool:
        return self._r is not None

    async def close(self) -> None:
        if self._r is not None:
            await self._r.aclose()

    def _failed(self, what: str, e: Exception) -> None:
        log.warning("cache %s failed: %s", what, type(e).__name__)  # class only: never content

    async def snapshot(self, topics: Iterable[str]) -> Snapshot | None:
        """The current generations, or None (cache off, down, not live, or a generation unseeded)."""
        ts = _topics(topics)
        if self._r is None or ts is None:
            return None
        try:
            live, *gens = await self._r.mget(LIVE_KEY, *[f"gen:{t}" for t in ts])
        except Exception as e:  # noqa: BLE001 - every cache error is a miss
            self._failed("snapshot", e)
            return None
        if live is None or any(g is None for g in gens):
            return None
        return Snapshot(tuple(ts), tuple(gens))

    async def get(self, key: str, topics: Iterable[str]) -> bytes | None:
        """The stored value, only when every topic generation still matches and the cache is live."""
        ts = _topics(topics)
        if self._r is None or ts is None:
            return None
        try:
            payload, live, *gens = await self._r.mget(key, LIVE_KEY, *[f"gen:{t}" for t in ts])
        except Exception as e:  # noqa: BLE001
            self._failed("get", e)
            return None
        if payload is None or live is None or any(g is None for g in gens):
            self._misses += 1
            return None
        head = Snapshot(tuple(ts), tuple(gens)).header() + b"\n"
        if not payload.startswith(head):
            self._misses += 1
            return None
        self._hits += 1
        return bytes(payload[len(head) :])

    async def put(self, key: str, value: bytes, snap: Snapshot, ttl_s: int) -> bool:
        """Store value only if nothing changed since `snap` and the heartbeat exists."""
        if self._put is None:
            return False
        try:
            keys = [key, LIVE_KEY, *[f"gen:{t}" for t in snap.topics]]
            args: list[Any] = [ttl_s, snap.header() + b"\n" + value, *snap.gens]
            return bool(await self._put(keys=keys, args=args))
        except Exception as e:  # noqa: BLE001
            self._failed("put", e)
            return False

    async def delete(self, key: str) -> None:
        """Drop an entry that failed its checks. Best effort: it expires by TTL anyway."""
        if self._r is None:
            return
        try:
            await self._r.delete(key)
        except Exception as e:  # noqa: BLE001
            self._failed("delete", e)

    async def bump(self, *topics: str) -> None:
        """Best effort direct invalidation after a commit; the outbox row is the guarantee."""
        ts = _topics(topics)
        if ts is None:
            ts = sorted(TOPICS)  # an unknown topic: invalidate everything rather than nothing
        if self._r is None or not ts:
            return
        try:
            await self.apply(ts)
        except Exception as e:  # noqa: BLE001
            self._failed("bump", e)

    async def apply(self, topics: Iterable[str]) -> None:
        """Bump the generation of each topic (a missing one becomes a fresh random value, never 1).
        Raises: the outbox worker must roll back on failure."""
        ts = _topics(topics)
        if self._r is None or self._bump is None or not ts:
            return
        await self._bump(keys=[f"gen:{t}" for t in ts], args=[_fresh() for _ in ts])

    async def seed(self) -> None:
        """Give every topic without a generation a random 48-bit one (after a flush), so an old
        value never comes back. Raises on a Redis error."""
        if self._r is None:
            return
        async with self._r.pipeline(transaction=False) as p:
            for t in sorted(TOPICS):
                p.set(f"gen:{t}", _fresh(), nx=True)
            await p.execute()

    async def renew(self) -> None:
        """Set the heartbeat. Raises on a Redis error."""
        if self._r is not None:
            await self._r.set(LIVE_KEY, b"1", ex=LIVE_TTL_S)

    async def count_prefix(self, prefix: str, max_calls: int = 200) -> int | None:
        """Keys that start with `prefix` (expired ones are already gone), by a bounded SCAN: never
        KEYS. None when Redis does not answer. A scan cut short by the bound gives the count so far."""
        if self._r is None:
            return None
        n, cursor = 0, 0
        try:
            for _ in range(max_calls):
                cursor, keys = await self._r.scan(cursor, match=prefix + "*", count=500)
                n += len(keys)
                if cursor == 0:
                    break
        except Exception as e:  # noqa: BLE001
            self._failed("scan", e)
            return None
        return n

    async def stats(self) -> dict[str, Any]:
        """Counters and state for the admin page: no keys, no values."""
        out: dict[str, Any] = {
            "enabled": self.enabled,
            "live": False,
            "hits": self._hits,
            "misses": self._misses,
            "answer_hits": self.answer_hits,
            "answer_misses": self.answer_misses,
            "answer_similar": self.answer_similar,
        }
        if self._r is None:
            return out
        try:
            live, *gens = await self._r.mget(LIVE_KEY, *[f"gen:{t}" for t in sorted(TOPICS)])
            info = await self._r.info("memory")
            out["live"] = live is not None
            out["seeded"] = all(g is not None for g in gens)
            out["entries"] = max(0, int(await self._r.dbsize()) - len(TOPICS) - 1)
            out["used_memory"] = int(info.get("used_memory", 0))
            out["answers_saved"] = await self.count_prefix("ans:")
        except Exception as e:  # noqa: BLE001
            self._failed("stats", e)
            out["live"] = False
            out["error"] = type(e).__name__
        return out


class OutboxWorker:
    """Turns `cache_outbox` rows into generation bumps. One dedicated Postgres connection (not the
    pool's) holds the advisory lock, LISTENs and runs the drain, so only one process works at a time."""

    def __init__(self, dsn: str, cache: Cache, batch: int = BATCH) -> None:
        self._batch = batch
        self._dsn = dsn
        self._cache = cache
        self._conn: asyncpg.Connection | None = None
        self._locked = False
        self._wake = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    @property
    def is_leader(self) -> bool:
        """True while this worker holds the advisory lock."""
        return self._locked

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.get_running_loop().create_task(self._run())

    async def close(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None
        await self._drop()

    async def _connection(self) -> asyncpg.Connection:
        if self._conn is None or self._conn.is_closed():
            self._conn = await asyncpg.connect(self._dsn, timeout=5, command_timeout=5)
            self._locked = False
        return self._conn

    async def _drop(self) -> None:
        conn, self._conn, self._locked = self._conn, None, False
        if conn is not None and not conn.is_closed():
            try:
                await asyncio.wait_for(conn.close(), 2)
            except Exception:  # noqa: BLE001 - already broken: terminate
                conn.terminate()

    async def drain(self) -> int:
        """One round: seed missing generations, apply every queued topic to Redis, delete the rows
        (one transaction: Redis first, then commit, so a crash repeats an INCR, which is harmless,
        and a failed INCR rolls back so the rows are retried), then renew the heartbeat unless a
        row has waited more than 5 s (renewed every tick, about 1 s, not every 5 s: it restores an
        evicted key at once). With caching off the rows are only deleted, so the table cannot grow. Returns the rows handled. Raises on a Postgres or Redis error."""
        conn = await self._connection()
        await self._cache.seed()
        async with conn.transaction():
            rows = await conn.fetch(
                "SELECT id, topic FROM cache_outbox ORDER BY id LIMIT $1 FOR UPDATE", self._batch
            )
            if rows:
                await self._cache.apply({r["topic"] for r in rows})
                await conn.execute(
                    "DELETE FROM cache_outbox WHERE id = ANY($1::bigint[])", [r["id"] for r in rows]
                )
        behind = await conn.fetchval(
            "SELECT EXISTS (SELECT 1 FROM cache_outbox WHERE created_at < now() - interval '5 seconds')"
        )
        if not behind:
            await self._cache.renew()
        return len(rows)

    async def _run(self) -> None:
        while True:
            try:
                conn = await self._connection()
                if not self._locked:
                    if not await conn.fetchval("SELECT pg_try_advisory_lock($1)", LOCK_KEY):
                        await asyncio.sleep(1)  # another process works; take over when it ends
                        continue
                    self._locked = True
                    await conn.add_listener(CHANNEL, lambda *_: self._wake.set())
                self._wake.clear()
                if await self.drain() >= self._batch:
                    continue  # a full batch: more is waiting, no pause
                try:
                    await asyncio.wait_for(self._wake.wait(), 1)
                except TimeoutError:
                    pass
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - keep going; the heartbeat lapses meanwhile
                log.warning("cache outbox worker failed: %s", type(e).__name__)
                await self._drop()
                await asyncio.sleep(1)


class Sealer:
    """AES-256-GCM sealing and HMAC for cached values; keys derive from one secret by HKDF with a
    distinct label per purpose, so a blob or MAC of one purpose is worthless for another."""

    def __init__(self, secret: str) -> None:
        self._secret = secret.encode()

    def _key(self, kind: str, purpose: str) -> bytes:
        info = f"warden-cache/{kind}/{purpose}".encode()
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(self._secret)

    def seal(self, purpose: str, data: bytes, aad: str) -> bytes:
        nonce = os.urandom(12)
        return nonce + AESGCM(self._key("aead", purpose)).encrypt(nonce, data, aad.encode())

    def open(self, purpose: str, blob: bytes, aad: str) -> bytes | None:
        """The plaintext, or None when the blob is short, altered, or for another purpose or key name."""
        if len(blob) < 12 + 16:
            return None
        try:
            return AESGCM(self._key("aead", purpose)).decrypt(blob[:12], blob[12:], aad.encode())
        except InvalidTag:
            return None

    def mac(self, purpose: str, data: bytes) -> str:
        h = hmac.HMAC(self._key("mac", purpose), hashes.SHA256())
        h.update(data)
        return h.finalize().hex()
