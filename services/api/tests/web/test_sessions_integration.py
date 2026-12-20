# ruff: noqa: F811, F401
import hashlib
import json
import os
import uuid
from collections.abc import AsyncIterator
from typing import Any

import asyncpg
import httpx
import pytest
import redis.asyncio as aioredis
from test_cache_integration import cache, worker
from warden_api.cache import Cache, OutboxWorker, Sealer
from warden_api.web.app import WebSettings, create_browser_app
from warden_api.web.passwords import hash_password
from warden_api.web.sessions import csrf_token_for

pytestmark = pytest.mark.integration

ORIGIN = "https://testserver"
ORIGIN2 = "https://testserver:8443"  # the second configured origin
PW = "correct horse battery"
DEFAULT_URL = "postgres://warden:warden-dev-only@localhost:5432/warden_test?sslmode=disable"
REDIS_URL = os.environ.get("WARDEN_TEST_REDIS_URL", "redis://localhost:6379/15")
COOKIE = "__Host-warden_session"


def db_url() -> str:
    return os.environ.get("WARDEN_TEST_DATABASE_URL", DEFAULT_URL).replace(
        "@postgres:", "@localhost:"
    )


@pytest.fixture(scope="module")
def pw_hash() -> str:
    return hash_password(PW)


@pytest.fixture
async def pool() -> AsyncIterator[asyncpg.Pool]:
    p = await asyncpg.create_pool(
        db_url(), min_size=1, max_size=16
    )  # a run's steps run in parallel
    yield p
    await p.close()


@pytest.fixture
async def user(pool: asyncpg.Pool, pw_hash: str) -> AsyncIterator[str]:
    """A scratch user (never a real one); its rows are removed afterwards (auth_events rows are
    append-only and stay, under the unique scratch id)."""
    uid = f"zz-sess-{uuid.uuid4().hex[:8]}"
    await pool.execute(
        "INSERT INTO principals (id, kind, name, attributes) VALUES ($1, 'user', $1, $2::jsonb)",
        uid,
        json.dumps({"roles": ["approver"]}),
    )
    await pool.execute(
        "INSERT INTO user_credentials (principal_id, password_hash) VALUES ($1, $2)", uid, pw_hash
    )
    yield uid
    await pool.execute("DELETE FROM user_sessions WHERE principal_id = $1", uid)
    await pool.execute("DELETE FROM user_credentials WHERE principal_id = $1", uid)
    await pool.execute("DELETE FROM principals WHERE id = $1", uid)


@pytest.fixture
async def redis() -> AsyncIterator[Any]:
    r = aioredis.from_url(REDIS_URL)
    await r.flushdb()
    yield r
    await r.flushdb()
    await r.aclose()


class Noclose:
    """The app closes its redis at shutdown; the fixture owns it."""

    def __init__(self, r: Any) -> None:
        self.r = r

    def __getattr__(self, name: str) -> Any:
        return getattr(self.r, name)

    async def aclose(self) -> None:
        pass


def make_client(
    pool: asyncpg.Pool, redis: Any, cache: Any = None, sealer: Any = None
) -> httpx.AsyncClient:
    async def get_pool() -> asyncpg.Pool:
        return pool

    app = create_browser_app(
        get_pool,
        Noclose(redis),
        object(),
        WebSettings((ORIGIN, ORIGIN2)),
        cache=cache,
        sealer=sealer,
    )
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("10.0.0.7", 1234)),
        base_url=ORIGIN,
        headers={"Origin": ORIGIN},
    )


@pytest.fixture
async def client(pool: asyncpg.Pool, redis: Any) -> AsyncIterator[httpx.AsyncClient]:
    async with make_client(pool, redis) as c:
        yield c


async def login(c: httpx.AsyncClient, user: str, password: str = PW) -> httpx.Response:
    return await c.post("/api/v1/login", json={"username": user, "password": password})


async def csrf(c: httpx.AsyncClient) -> dict[str, str]:
    r = await c.get("/api/v1/session")
    assert r.status_code == 200
    return {"X-CSRF-Token": r.json()["csrf_token"]}


def sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


async def test_login_session_cookie(pool: asyncpg.Pool, redis: Any, user: str) -> None:
    """Host-locked cookie, only its hash stored, a new session id on every login (fixation), the
    csrf token stable per session, and a relogin revokes the session it presented."""
    async with make_client(pool, redis) as a, make_client(pool, redis) as b:
        ra = await login(a, user)
        assert ra.status_code == 200
        assert ra.json() == {"principal_id": user, "roles": ["approver"]}
        sc = ra.headers["set-cookie"]
        assert sc.startswith(f"{COOKIE}=")
        for attr in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/"):
            assert attr in sc
        assert "domain" not in sc.lower()
        raw = sc.split("=", 1)[1].split(";")[0]
        ids = [
            r["id"]
            for r in await pool.fetch("SELECT id FROM user_sessions WHERE principal_id=$1", user)
        ]
        assert ids == [sha(raw)] and raw not in ids

        one = (await a.get("/api/v1/session")).json()
        two = (await a.get("/api/v1/session")).json()
        assert one == two and one["principal_id"] == user and one["roles"] == ["approver"]
        assert len(one["csrf_token"]) >= 32

        rb = await login(b, user)  # a second browser: its own session, the first stays valid
        assert ra.headers["set-cookie"].split(";")[0] != rb.headers["set-cookie"].split(";")[0]
        assert (await b.post("/api/v1/logout", headers=await csrf(b))).status_code == 204
        assert (await a.get("/api/v1/session")).status_code == 200

        old = a.cookies[COOKIE]
        await login(a, user)  # sends the old cookie
        assert a.cookies[COOKIE] != old
        a.cookies.set(COOKIE, old)
        assert (await a.get("/api/v1/session")).status_code == 401


async def test_unauthenticated_requests_are_401(client: httpx.AsyncClient) -> None:
    for cookie in (None, "forged"):
        if cookie:
            client.cookies.set(COOKIE, cookie)
        r = await client.get("/api/v1/session")
        assert r.status_code == 401 and r.json()["code"] == "SESSION_INVALID"


async def test_csrf_derived_token_and_origin(client: httpx.AsyncClient, user: str) -> None:
    r = await client.post(
        "/api/v1/login",
        json={"username": user, "password": PW},
        headers={"Origin": "https://evil.test"},
    )
    assert r.status_code == 403 and r.json()["code"] == "CSRF_FAILED"
    await login(client, user)
    good = await csrf(client)
    url = "/api/v1/logout"
    for headers in (
        {},  # no token
        {"X-CSRF-Token": "wrong"},
        {**good, "Origin": "https://evil.test"},
        {**good, "Origin": "https://testserver:8444"},  # not configured
        {**good, "Origin": "HTTPS://TESTSERVER"},  # exact match only
        {**good, "Origin": "null"},  # opaque origins
        {**good, "Sec-Fetch-Site": "cross-site"},
    ):
        r = await client.post(url, headers=headers)
        assert r.status_code == 403 and r.json()["code"] == "CSRF_FAILED", headers
    assert (await client.get("/api/v1/session")).status_code == 200  # nothing was logged out
    # either configured origin passes the Origin check
    r = await client.post(url, headers={**good, "Origin": ORIGIN2, "Sec-Fetch-Site": "same-origin"})
    assert r.status_code == 204
    await login(client, user)
    r = await client.post(url, headers={**await csrf(client), "Sec-Fetch-Site": "same-origin"})
    assert r.status_code == 204


async def test_logout_and_password_change_revoke(pool: asyncpg.Pool, redis: Any, user: str) -> None:
    async with make_client(pool, redis) as c:
        await login(c, user)
        cookie = c.cookies[COOKIE]
        assert (await c.post("/api/v1/logout", headers=await csrf(c))).status_code == 204
    async with make_client(pool, redis) as stolen:  # the logged-out cookie is dead
        stolen.cookies.set(COOKIE, cookie)
        r = await stolen.get("/api/v1/session")
        assert r.status_code == 401 and r.json()["code"] == "SESSION_INVALID"

    async with make_client(pool, redis) as a, make_client(pool, redis) as b:
        await login(a, user)
        await login(b, user)
        h = await csrf(a)
        r = await a.post(  # validation: too short is refused and never echoed, wrong current too
            "/api/v1/password", headers=h, json={"current_password": PW, "new_password": "short"}
        )
        assert r.status_code == 422 and "short" not in r.text
        r = await a.post(  # MIN_PASSWORD_LEN is 12: eleven characters is still refused
            "/api/v1/password",
            headers=h,
            json={"current_password": PW, "new_password": "elevenchars"},
        )
        assert r.status_code == 422
        r = await a.post(
            "/api/v1/password",
            headers=h,
            json={"current_password": "wrong password!!", "new_password": "a brand new passphrase"},
        )
        assert r.status_code == 403 and r.json()["code"] == "PASSWORD_INVALID"
        assert (await a.get("/api/v1/session")).status_code == 200  # still logged in
        r = await a.post(
            "/api/v1/password",
            headers=h,
            json={"current_password": PW, "new_password": "a brand new passphrase"},
        )
        assert r.status_code == 204
        for c in (a, b):  # a password change revokes every session
            r = await c.get("/api/v1/session")
            assert r.status_code == 401 and r.json()["code"] == "SESSION_INVALID"
        assert (await login(a, user)).status_code == 401  # old password gone
        assert (await login(a, user, "a brand new passphrase")).status_code == 200


async def test_password_change_between_verify_and_insert_leaves_no_session(
    client: httpx.AsyncClient,
    user: str,
    pool: asyncpg.Pool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from warden_api.web import auth_routes

    real = auth_routes._verify

    async def verify_then_change(password_hash: str, password: str) -> bool:
        ok = await real(password_hash, password)
        await pool.execute(  # the password change commits after the verify
            "UPDATE user_credentials SET password_hash = $2 WHERE principal_id = $1",
            user,
            hash_password("a brand new passphrase"),
        )
        return ok

    monkeypatch.setattr(auth_routes, "_verify", verify_then_change)
    r = await login(client, user)
    assert r.status_code == 401 and r.json()["code"] == "LOGIN_FAILED"
    assert "set-cookie" not in r.headers
    assert (
        await pool.fetchval("SELECT count(*) FROM user_sessions WHERE principal_id=$1", user) == 0
    )


async def test_session_timeouts(client: httpx.AsyncClient, user: str, pool: asyncpg.Pool) -> None:
    await login(client, user)
    await pool.execute(
        "UPDATE user_sessions SET last_seen_at = now() - interval '31 minutes' "
        "WHERE principal_id = $1",
        user,
    )
    assert (await client.get("/api/v1/session")).status_code == 401
    await login(client, user)
    before = await pool.fetchval(
        "SELECT last_seen_at FROM user_sessions WHERE principal_id=$1 AND revoked_at IS NULL "
        "ORDER BY created_at DESC LIMIT 1",
        user,
    )
    assert (await client.get("/api/v1/session")).status_code == 200
    after = await pool.fetchval(
        "SELECT last_seen_at FROM user_sessions WHERE principal_id=$1 AND revoked_at IS NULL "
        "ORDER BY created_at DESC LIMIT 1",
        user,
    )
    assert after >= before  # last_seen_at is bumped on use
    await pool.execute(
        "UPDATE user_sessions SET created_at = now() - interval '8 hours 1 minute' "
        "WHERE principal_id = $1",
        user,
    )
    r = await client.get("/api/v1/session")
    assert r.status_code == 401 and r.json()["code"] == "SESSION_INVALID"


async def test_who_cannot_log_in(client: httpx.AsyncClient, user: str, pool: asyncpg.Pool) -> None:
    await login(client, user)
    await pool.execute("UPDATE principals SET disabled_at = now() WHERE id = $1", user)
    assert (await client.get("/api/v1/session")).status_code == 401  # the session dies with it
    r = await login(client, user)
    assert r.status_code == 401 and r.json()["code"] == "LOGIN_FAILED"
    await pool.execute(
        "UPDATE principals SET disabled_at = NULL, kind = 'service' WHERE id = $1", user
    )
    assert (await login(client, user)).status_code == 401  # not a user principal
    await pool.execute("UPDATE principals SET kind = 'user' WHERE id = $1", user)
    await pool.execute("DELETE FROM user_credentials WHERE principal_id = $1", user)
    r = await login(client, user)
    assert r.status_code == 401 and r.json()["code"] == "LOGIN_FAILED"  # no credentials


async def test_unknown_and_wrong_identical(client: httpx.AsyncClient, user: str) -> None:
    a = await login(client, "zz-nobody", "whatever password")
    b = await login(client, user, "whatever password")
    assert a.status_code == b.status_code == 401
    assert a.content == b.content and a.json()["code"] == "LOGIN_FAILED"


async def test_auth_events_no_secrets(pool: asyncpg.Pool, redis: Any, user: str) -> None:
    new_pw = "a brand new passphrase"
    async with make_client(pool, redis) as c:
        await login(c, user, "wrong password!!")
        await login(c, user)
        cookie = c.cookies[COOKIE]
        await c.post("/api/v1/logout", headers=await csrf(c))
        await login(c, user)
        await c.post(
            "/api/v1/password",
            headers=await csrf(c),
            json={"current_password": PW, "new_password": new_pw},
        )
    rows = await pool.fetch("SELECT * FROM auth_events WHERE principal_id = $1 ORDER BY id", user)
    assert [r["kind"] for r in rows] == [
        "login_failed", "login_ok", "logout", "login_ok", "password_changed"
    ]  # fmt: skip
    blob = json.dumps([[str(v) for v in r.values()] for r in rows])
    for secret in (PW, new_pw, "wrong password!!", cookie, sha(cookie)):
        assert secret not in blob


async def last_seen(pool: asyncpg.Pool, user: str) -> Any:
    return await pool.fetchval(
        "SELECT last_seen_at FROM user_sessions WHERE principal_id = $1 AND revoked_at IS NULL",
        user,
    )


async def test_cached_session_fails_closed(
    pool: asyncpg.Pool, redis: Any, user: str, cache: Cache, worker: OutboxWorker
) -> None:
    sealer = Sealer("test-secret")
    async with make_client(pool, redis, cache, sealer) as c, make_client(pool, redis) as plain:
        await login(c, user)
        token = c.cookies[COOKIE]
        key = "sess:" + hashlib.sha256(token.encode()).hexdigest()
        assert (await c.get("/api/v1/session")).json()["groups"] == []  # miss: touched and stored
        assert 0 < await cache._r.ttl(key) <= 60
        assert [k async for k in cache._r.scan_iter("sess:*")] == [key.encode()]
        assert token.encode() not in await cache._r.get(key)
        await pool.execute(  # age the row: a hit must not touch last_seen_at
            "UPDATE user_sessions SET last_seen_at = last_seen_at - interval '10 seconds' "
            "WHERE principal_id = $1",
            user,
        )
        before = await last_seen(pool, user)
        assert (await c.get("/api/v1/session")).status_code == 200
        assert await last_seen(pool, user) == before  # no user_sessions write on a hit

        # revoked in Postgres but the worker has not run: only the safe, non-role GET is stale;
        # every other route (a role-checking GET, any write) asks Postgres and refuses
        await pool.execute(
            "UPDATE user_sessions SET revoked_at = now() WHERE principal_id = $1", user
        )
        h = {"X-CSRF-Token": csrf_token_for(token)}
        assert (await c.get("/api/v1/session")).status_code == 200
        assert (await c.get("/api/v1/runs")).status_code == 401
        assert (await c.get("/api/v1/admin/users")).status_code == 401
        assert (await c.post("/api/v1/logout", headers=h)).status_code == 401
        await worker.drain()  # the worker applies the `sessions` topic
        assert (await c.get("/api/v1/session")).status_code == 401
        # a poisoned entry is a miss, and is deleted
        snap = await cache.snapshot(["sessions", "org"])
        assert snap is not None and await cache.put(key, b"x" * 64, snap, 60)
        assert (await c.get("/api/v1/session")).status_code == 401
        assert await cache._r.exists(key) == 0

        # logout, logout everywhere and a password change refuse the next request at once (the
        # direct bump), with the worker not running; their rows are in the outbox for `sessions`
        await pool.execute("DELETE FROM cache_outbox")
        await login(c, user)
        await login(plain, user)
        assert (await c.get("/api/v1/session")).status_code == 200
        stolen = c.cookies[COOKIE]
        assert (await c.post("/api/v1/logout", headers=await csrf(c))).status_code == 204
        assert (
            await pool.fetchval("SELECT count(*) FROM cache_outbox WHERE topic = 'sessions'") >= 1
        )
        c.cookies.set(COOKIE, stolen)
        assert (await c.get("/api/v1/session")).status_code == 401

        c.cookies.clear()
        await login(c, user)
        assert (await c.get("/api/v1/session")).status_code == 200
        live = c.cookies[COOKIE]
        r = await c.post(
            "/api/v1/password",
            headers=await csrf(c),
            json={"current_password": PW, "new_password": "a brand new passphrase"},
        )
        assert r.status_code == 204
        c.cookies.clear()
        c.cookies.set(COOKIE, live)
        assert (await c.get("/api/v1/session")).status_code == 401


async def test_cached_session_lifetime(
    pool: asyncpg.Pool, redis: Any, user: str, cache: Cache, worker: OutboxWorker
) -> None:
    async with make_client(pool, redis, cache, Sealer("test-secret")) as c:
        await login(c, user)
        key = "sess:" + hashlib.sha256(c.cookies[COOKIE].encode()).hexdigest()
        await pool.execute(  # 20 s left of the 8 h limit: the entry may not outlive it
            "UPDATE user_sessions SET created_at = now() - interval '8 hours' + interval '20 seconds'"
            " WHERE principal_id = $1",
            user,
        )
        assert (await c.get("/api/v1/session")).status_code == 200
        assert 0 < await cache._r.ttl(key) <= 20
        await pool.execute(  # idle past 30 min: a miss never touches, so it is refused
            "UPDATE user_sessions SET last_seen_at = now() - interval '31 minutes' "
            "WHERE principal_id = $1",
            user,
        )
        await cache._r.delete(key)
        assert (await c.get("/api/v1/session")).status_code == 401
