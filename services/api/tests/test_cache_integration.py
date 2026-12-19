"""The answer cache and its change queue against warden_test and the test Redis (db 14).

The auth-failure case uses a password against the test Redis, which has none: the server answers
the AUTH with an error, which is the same exception path as a wrong password on cache-redis.
"""

import asyncio
import os
import uuid
from collections.abc import AsyncIterator, Iterable

import asyncpg
import pytest
import redis.asyncio as aioredis
from warden_api.cache import TOPICS, Cache, OutboxWorker, Sealer

pytestmark = pytest.mark.integration

DEFAULT_URL = "postgres://warden:warden-dev-only@localhost:5432/warden_test?sslmode=disable"
BASE_REDIS = os.environ.get("WARDEN_TEST_REDIS_URL", "redis://localhost:6379/15").rsplit("/", 1)[0]
CACHE_URL = f"{BASE_REDIS}/14"


def db_url() -> str:
    return os.environ.get("WARDEN_TEST_DATABASE_URL", DEFAULT_URL).replace(
        "@postgres:", "@localhost:"
    )


@pytest.fixture
async def pool() -> AsyncIterator[asyncpg.Pool]:
    p = await asyncpg.create_pool(db_url(), min_size=1, max_size=4)
    yield p
    await p.close()


@pytest.fixture
async def cache() -> AsyncIterator[Cache]:
    raw = aioredis.from_url(CACHE_URL)
    await raw.flushdb()
    c = Cache(CACHE_URL)
    yield c
    await c.close()
    await raw.flushdb()
    await raw.aclose()


@pytest.fixture
async def worker(pool: asyncpg.Pool, cache: Cache) -> AsyncIterator[OutboxWorker]:
    await pool.execute("DELETE FROM cache_outbox")
    w = OutboxWorker(db_url(), cache)
    await w.drain()  # seeds the generations and the heartbeat
    yield w
    await w.close()
    await pool.execute("DELETE FROM cache_outbox")


async def saved(cache: Cache, key: str, topics: list[str]) -> bool:
    snap = await cache.snapshot(topics)
    assert snap is not None
    return await cache.put(key, b"answer", snap, 60)


async def test_put_get_and_change_after_snapshot(cache: Cache, worker: OutboxWorker) -> None:
    assert await cache.get("ans:k", ["org", "documents"]) is None
    assert await saved(cache, "ans:k", ["org", "documents"])
    assert await cache.get("ans:k", ["org", "documents"]) == b"answer"
    assert await cache.get("ans:k", ["org"]) is None  # a different dependency set is a miss
    snap = await cache.snapshot(["org"])
    assert snap is not None
    await cache.bump("org")  # the change lands after the snapshot: the save is refused
    assert await cache.put("ans:late", b"x", snap, 60) is False
    assert await cache.get("ans:late", ["org"]) is None
    assert await cache.get("ans:k", ["org", "documents"]) is None  # and the old entry is stale
    stats = await cache.stats()
    assert stats["live"] is True


@pytest.mark.parametrize(
    ("topic", "sql"),
    [
        ("org", "INSERT INTO group_members SELECT 'zz-nogroup', 'zz-nomember' WHERE false"),
        ("documents", "UPDATE documents SET deleted_at = deleted_at WHERE false"),
        ("policy", "UPDATE agents SET purpose = purpose WHERE false"),
        ("tools", "UPDATE tool_servers SET name = name WHERE false"),
        ("models", "UPDATE settings SET value = value WHERE key = 'chat_planner'"),
        ("sessions", "UPDATE user_sessions SET revoked_at = revoked_at WHERE false"),
    ],
)
async def test_each_topic_table_change_invalidates(
    pool: asyncpg.Pool, cache: Cache, worker: OutboxWorker, topic: str, sql: str
) -> None:
    assert topic in TOPICS
    assert await saved(cache, "ans:t", [topic])
    assert await cache.get("ans:t", [topic]) == b"answer"
    await pool.execute(sql)  # statement-level: fires even when no row matches
    assert await worker.drain() >= 1  # other suites may add rows of their own
    assert await cache.get("ans:t", [topic]) is None
    assert await worker.drain() == 0


async def test_last_seen_update_writes_no_outbox_row(
    pool: asyncpg.Pool, worker: OutboxWorker
) -> None:
    uid = f"zz-cache-{uuid.uuid4().hex[:8]}"
    await pool.execute("INSERT INTO principals (id, kind, name) VALUES ($1, 'user', $1)", uid)
    sid = uuid.uuid4().hex
    try:
        await pool.execute(
            "INSERT INTO user_sessions (id, principal_id, expires_at) "
            "VALUES ($1, $2, now() + interval '1 hour')",
            sid,
            uid,
        )
        await worker.drain()
        count = "SELECT count(*) FROM cache_outbox WHERE topic = 'sessions'"
        before = await pool.fetchval(count)  # topic-scoped: other suites write the other topics
        await pool.execute("UPDATE user_sessions SET last_seen_at = now() WHERE id = $1", sid)
        assert await pool.fetchval(count) == before
        await pool.execute("UPDATE user_sessions SET revoked_at = now() WHERE id = $1", sid)
        assert await pool.fetchval(count) == before + 1
    finally:
        await pool.execute("DELETE FROM user_sessions WHERE id = $1", sid)
        await pool.execute("DELETE FROM principals WHERE id = $1", uid)


async def test_heartbeat_gone_means_miss(cache: Cache, worker: OutboxWorker) -> None:
    assert await saved(cache, "ans:h", ["org"])
    raw = aioredis.from_url(CACHE_URL)
    try:
        await raw.delete("cache:live")
    finally:
        await raw.aclose()
    assert await cache.get("ans:h", ["org"]) is None
    assert await cache.snapshot(["org"]) is None


class ApplyFails(Cache):
    """Seeding works; the generation step fails after the drain transaction has read its rows."""

    async def apply(self, topics: Iterable[str]) -> None:
        raise ConnectionError("redis went away mid-drain")


async def test_redis_before_delete_failed_bump_keeps_rows_for_the_next_drain(
    pool: asyncpg.Pool, cache: Cache, worker: OutboxWorker
) -> None:
    assert await saved(cache, "ans:r", ["models"])
    rid = await pool.fetchval("INSERT INTO cache_outbox (topic) VALUES ('models') RETURNING id")
    broken = OutboxWorker(db_url(), ApplyFails(CACHE_URL))
    try:
        with pytest.raises(ConnectionError):
            await broken.drain()
    finally:
        await broken.close()
    assert await pool.fetchval("SELECT count(*) FROM cache_outbox WHERE id = $1", rid) == 1
    assert await cache.get("ans:r", ["models"]) == b"answer"  # nothing was bumped
    assert await worker.drain() >= 1  # the next drain applies the same row
    assert await pool.fetchval("SELECT count(*) FROM cache_outbox WHERE id = $1", rid) == 0
    assert await cache.get("ans:r", ["models"]) is None


async def test_bump_on_a_missing_generation_is_random_never_one(
    cache: Cache, worker: OutboxWorker
) -> None:
    raw = aioredis.from_url(CACHE_URL)
    try:
        old = await cache.snapshot(["org"])
        assert old is not None
        for _ in range(2):  # two restarts, each with a bump before the worker seeds
            await raw.flushdb()
            await cache.bump("org")
            assert int(await raw.get("gen:org") or 0) > 1 << 16
            await worker.drain()
            snap = await cache.snapshot(["org"])
            assert snap is not None
            assert snap.gens != old.gens
            assert await cache.put("ans:old", b"x", old, 60) is False
            old = snap
    finally:
        await raw.aclose()


async def test_worker_loop_heartbeat_batches_and_takeover(pool: asyncpg.Pool, cache: Cache) -> None:
    await pool.execute("DELETE FROM cache_outbox")
    raw = aioredis.from_url(CACHE_URL)
    a = b = None
    try:
        # old rows beyond the batch: drained, but the heartbeat is withheld while any is older than 5 s
        for _ in range(3):
            await pool.execute(
                "INSERT INTO cache_outbox (topic, created_at) VALUES ('org', now() - interval '10 s')"
            )
        w = OutboxWorker(db_url(), cache, batch=1)
        try:
            assert await w.drain() == 1
            assert await raw.exists("cache:live") == 0
            assert await w.drain() == 1
            assert await raw.exists("cache:live") == 0
            assert await w.drain() == 1  # empty afterwards: renewed
            assert await raw.exists("cache:live") == 1
        finally:
            await w.close()
        # the loop follows a full batch at once, and a second worker takes over a dropped leader
        a = OutboxWorker(db_url(), cache, batch=1)
        b = OutboxWorker(db_url(), cache, batch=1)
        a.start()
        for _ in range(50):
            if a.is_leader:
                break
            await asyncio.sleep(0.1)
        assert a.is_leader
        b.start()
        await asyncio.sleep(0.3)
        assert not b.is_leader
        await pool.execute("SELECT pg_terminate_backend($1)", a._conn.get_server_pid())  # type: ignore[union-attr]
        await a.close()
        for _ in range(50):
            if b.is_leader:
                break
            await asyncio.sleep(0.1)
        assert b.is_leader
        gen = await raw.get("gen:models")
        for _ in range(3):
            await pool.execute("INSERT INTO cache_outbox (topic) VALUES ('models')")
        for _ in range(30):
            if await raw.get("gen:models") != gen:
                break
            await asyncio.sleep(0.1)
        assert await raw.get("gen:models") != gen
    finally:
        for x in (a, b):
            if x is not None:
                await x.close()
        await raw.aclose()
        await pool.execute("DELETE FROM cache_outbox")


async def test_unusable_redis_is_a_miss_never_an_exception(cache: Cache) -> None:
    for url, password in (
        ("redis://127.0.0.1:1/0", ""),  # down
        (CACHE_URL, "wrong/pass@word:#?"),  # auth refused; no URL escaping needed
        ("redis://host:not-a-port/0", "x"),  # does not parse: caching off, no exception
    ):
        c = Cache(url, password)
        try:
            snap = await cache.snapshot(["org"])
            assert await c.snapshot(["org"]) is None
            assert await c.get("ans:x", ["org"]) is None
            assert snap is None or await c.put("ans:x", b"v", snap, 60) is False
            await c.bump("org")  # logged, not raised
            assert (await c.stats())["live"] is False
        finally:
            await c.close()
    off = Cache("")  # empty URL: caching is off
    assert await off.snapshot(["org"]) is None
    assert await off.get("ans:x", ["org"]) is None


def test_sealer_tampered_or_misused_blob_opens_as_none() -> None:
    s = Sealer("a-service-secret")
    blob = s.seal("answer", b"hello", "ans:k")
    assert s.open("answer", blob, "ans:k") == b"hello"
    assert s.open("answer", blob, "ans:other") is None  # bound to its key name
    assert s.open("queue", blob, "ans:k") is None  # bound to its purpose
    assert Sealer("another-secret").open("answer", blob, "ans:k") is None
    assert s.open("answer", blob[:-1] + bytes([blob[-1] ^ 1]), "ans:k") is None
    assert s.open("answer", b"short", "ans:k") is None
    assert s.mac("answer", b"q") == s.mac("answer", b"q")
    assert s.mac("answer", b"q") != s.mac("queue", b"q")
    assert "q" not in s.mac("answer", b"q")
