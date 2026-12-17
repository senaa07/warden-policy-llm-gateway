# ruff: noqa: F811, F401
import asyncio
import json
from typing import Any

import asyncpg
import httpx
import pytest

# the fixtures and helpers of the session tests are reused as they are
from test_sessions_integration import (
    COOKIE,
    PW,
    client,
    csrf,
    login,
    make_client,
    pool,
    pw_hash,
    redis,
    user,
)
from warden_api.web import auth_routes, passwords
from warden_api.web.throttle import ip_key, user_key

pytestmark = pytest.mark.integration
WRONG = "wrong password!!"


async def kinds(pool: asyncpg.Pool, user: str) -> list[str]:
    rows = await pool.fetch("SELECT kind FROM auth_events WHERE principal_id=$1 ORDER BY id", user)
    return [r["kind"] for r in rows]


async def test_five_failures_lock_even_the_right_password(
    client: httpx.AsyncClient, user: str, pool: asyncpg.Pool
) -> None:
    for _ in range(5):
        assert (await login(client, user, WRONG)).status_code == 401
    r = await login(client, user)
    assert r.status_code == 429 and r.json()["code"] == "LOGIN_LOCKED"
    assert await kinds(pool, user) == ["login_failed"] * 5 + ["lockout"]  # reported once
    row = await pool.fetchrow(
        "SELECT failed_count, locked_until FROM user_credentials WHERE principal_id=$1", user
    )
    assert row is not None
    assert row["failed_count"] == 5 and row["locked_until"] is not None  # mirrored for admins
    blocked = await pool.fetchval("SELECT count(*) FROM auth_events WHERE kind='login_blocked'")
    assert blocked >= 1


async def test_unknown_username_locks_the_same(client: httpx.AsyncClient) -> None:
    for _ in range(5):
        assert (await login(client, "zz-ghost", WRONG)).status_code == 401
    r = await login(client, "zz-ghost", WRONG)
    assert r.status_code == 429 and r.json()["code"] == "LOGIN_LOCKED"


async def test_ip_limit_across_usernames(client: httpx.AsyncClient) -> None:
    for i in range(20):
        assert (await login(client, f"zz-nobody-{i}", WRONG)).status_code == 401
    assert (await login(client, "zz-nobody-x", WRONG)).status_code == 429


async def test_ttl_expiry_and_success_reset(
    client: httpx.AsyncClient, user: str, redis: Any, pool: asyncpg.Pool
) -> None:
    for _ in range(5):
        await login(client, user, WRONG)
    assert (await login(client, user)).status_code == 429
    assert 0 < await redis.ttl(user_key(user)) <= 900
    await redis.delete(user_key(user))  # the TTL passed
    assert (await login(client, user)).status_code == 200
    assert await redis.get(user_key(user)) is None  # counter reset by the success
    assert await redis.get(ip_key("10.0.0.7")) == b"5"  # only the 5 failures count for the IP
    for _ in range(4):  # four more failures are fine again
        assert (await login(client, user, WRONG)).status_code == 401
    assert (
        await pool.fetchval("SELECT failed_count FROM user_credentials WHERE principal_id=$1", user)
        == 4
    )
    assert (await login(client, user)).status_code == 200
    assert (
        await pool.fetchval("SELECT failed_count FROM user_credentials WHERE principal_id=$1", user)
        == 0
    )


async def test_parallel_wrong_guesses_cannot_exceed_the_limit(
    client: httpx.AsyncClient, user: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    reached = 0
    real = passwords.verify_password

    def counting(h: str, p: str) -> bool:
        nonlocal reached
        reached += 1
        return real(h, p)

    monkeypatch.setattr(auth_routes, "verify_password", counting, raising=True)
    rs = await asyncio.gather(*(login(client, user, WRONG) for _ in range(20)))
    codes = sorted(r.status_code for r in rs)
    assert codes == [401] * 5 + [429] * 15
    assert reached == 5
    assert (await login(client, user)).status_code == 429


async def test_busy_is_503_and_not_counted(
    client: httpx.AsyncClient, user: str, redis: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    held = asyncio.Semaphore(1)
    await held.acquire()  # every slot taken
    monkeypatch.setattr(auth_routes, "_argon_slots", held)
    monkeypatch.setattr(auth_routes, "SLOT_TIMEOUT_S", 0.05)
    for name in (user, "zz-ghost"):  # known and unknown: the same answer
        r = await login(client, name, WRONG)
        assert r.status_code == 503 and r.json()["code"] == "LOGIN_BUSY"
        assert await redis.get(user_key(name)) is None  # the attempt was released
    assert await redis.get(ip_key("10.0.0.7")) is None


async def test_password_failed_event_and_throttle(
    client: httpx.AsyncClient, user: str, pool: asyncpg.Pool
) -> None:
    await login(client, user)
    h = await csrf(client)
    body = {"current_password": WRONG, "new_password": "a brand new passphrase"}
    r = await client.post("/api/v1/password", headers=h, json=body)
    assert r.status_code == 403 and r.json()["code"] == "PASSWORD_INVALID"
    assert (await kinds(pool, user))[-1] == "password_failed"
    for _ in range(4):
        await client.post("/api/v1/password", headers=h, json=body)
    r = await client.post("/api/v1/password", headers=h, json=body)
    assert r.status_code == 429  # locked after 5 wrong current passwords
    detail = await pool.fetch("SELECT detail FROM auth_events WHERE principal_id=$1", user)
    assert WRONG not in json.dumps([dict(d) for d in detail], default=str)


async def test_no_session_created_when_locked(
    client: httpx.AsyncClient, user: str, pool: asyncpg.Pool
) -> None:
    for _ in range(5):
        await login(client, user, WRONG)
    await login(client, user)
    assert (
        await pool.fetchval("SELECT count(*) FROM user_sessions WHERE principal_id=$1", user) == 0
    )
    assert COOKIE not in client.cookies


class SpyConn:
    def __init__(self, conn: Any, log: list[Any]) -> None:
        self.conn, self.log = conn, log

    def transaction(self) -> Any:
        self.log.append("TRANSACTION")
        return self.conn.transaction()

    async def execute(self, sql: str, *args: Any) -> Any:
        self.log.append(" ".join(sql.split()))
        return await self.conn.execute(sql, *args)


class SpyPool:
    """Records every statement and transaction the app runs against the pool."""

    def __init__(self, pool: asyncpg.Pool) -> None:
        self.pool, self.log = pool, []  # type: ignore[var-annotated]

    def acquire(self) -> Any:
        spy = self

        class Ctx:
            async def __aenter__(self) -> SpyConn:
                self.c = await spy.pool.acquire()
                return SpyConn(self.c, spy.log)

            async def __aexit__(self, *exc: object) -> None:
                await spy.pool.release(self.c)

        return Ctx()

    def __getattr__(self, name: str) -> Any:
        fn = getattr(self.pool, name)

        async def call(sql: str, *args: Any) -> Any:
            self.log.append(" ".join(sql.split()))
            return await fn(sql, *args)

        return call


async def test_known_and_unknown_failure_do_the_same_db_work(
    pool: asyncpg.Pool, redis: Any, user: str
) -> None:
    async def one_failure(name: str) -> tuple[list[Any], httpx.Response]:
        spy = SpyPool(pool)
        async with make_client(spy, redis) as c:  # type: ignore[arg-type]
            r = await login(c, name, WRONG)
        return spy.log, r

    known_log, known = await one_failure(user)
    unknown_log, unknown = await one_failure("zz-ghost")
    assert known.content == unknown.content and known.status_code == 401
    assert known_log == unknown_log  # identical statements, in order
    assert known_log.count("TRANSACTION") == 1  # mirror update and audit insert: one commit
    assert any("UPDATE user_credentials" in s for s in known_log if s != "TRANSACTION")


async def test_blocked_audit_is_bounded(
    client: httpx.AsyncClient, user: str, pool: asyncpg.Pool
) -> None:
    for _ in range(5):
        await login(client, user, WRONG)
    before = await pool.fetchval("SELECT count(*) FROM auth_events WHERE kind='login_blocked'")
    for _ in range(50):
        assert (await login(client, user, WRONG)).status_code == 429
    after = await pool.fetchval("SELECT count(*) FROM auth_events WHERE kind='login_blocked'")
    assert after - before <= 2
    principals = await pool.fetch(
        "SELECT principal_id FROM auth_events WHERE kind='login_blocked' AND ip = '10.0.0.7' "
        "AND at > now() - interval '1 minute' AND principal_id IS NOT NULL AND principal_id = $1",
        user,
    )
    assert principals == []  # a refused login never names the user


async def test_locked_known_and_unknown_bodies_identical(
    client: httpx.AsyncClient, user: str
) -> None:
    for name in (user, "zz-ghost"):
        for _ in range(5):
            await login(client, name, WRONG)
    # the IP is at 10 of 20 here, the usernames are locked
    a, b = await login(client, user, WRONG), await login(client, "zz-ghost", WRONG)
    assert a.status_code == b.status_code == 429 and a.content == b.content


async def test_redis_down_fails_closed_without_verify(
    pool: asyncpg.Pool, user: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Down:
        async def eval(self, *a: Any) -> Any:
            raise ConnectionError("redis down")

        async def aclose(self) -> None:
            pass

    called = False

    def verify(*a: Any) -> bool:
        nonlocal called
        called = True
        return True

    monkeypatch.setattr(auth_routes, "verify_password", verify)
    async with make_client(pool, Down()) as c:
        r = await login(c, user)
    assert r.status_code == 500 and r.json()["code"] == "INTERNAL"
    assert not called and COOKIE not in c.cookies


async def test_blocked_ip_with_random_usernames_writes_one_row_and_no_user_keys(
    client: httpx.AsyncClient, pool: asyncpg.Pool, redis: Any
) -> None:
    for i in range(20):
        await login(client, f"zz-fill-{i}", WRONG)  # the IP is now at its limit
    before = await pool.fetchval("SELECT count(*) FROM auth_events WHERE kind='login_blocked'")
    for i in range(50):
        assert (await login(client, f"zz-rand-{i}", WRONG)).status_code == 429
    after = await pool.fetchval("SELECT count(*) FROM auth_events WHERE kind='login_blocked'")
    assert after - before <= 1
    assert [k async for k in redis.scan_iter("warden:login:blocked-logged:user:*")] == []
    assert [k async for k in redis.scan_iter("warden:login:user:zz-rand-*")] == []
