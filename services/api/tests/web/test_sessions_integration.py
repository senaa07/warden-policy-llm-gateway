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
from warden_api.web.app import WebSettings, create_browser_app
from warden_api.web.passwords import hash_password

pytestmark = pytest.mark.integration

ORIGIN = "https://testserver"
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
    p = await asyncpg.create_pool(db_url(), min_size=1, max_size=4)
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


def make_client(pool: asyncpg.Pool, redis: Any) -> httpx.AsyncClient:
    async def get_pool() -> asyncpg.Pool:
        return pool

    app = create_browser_app(get_pool, Noclose(redis), object(), WebSettings(ORIGIN))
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


async def test_login_sets_host_cookie(
    client: httpx.AsyncClient, user: str, pool: asyncpg.Pool
) -> None:
    r = await login(client, user)
    assert r.status_code == 200
    assert r.json() == {"principal_id": user, "roles": ["approver"]}
    sc = r.headers["set-cookie"]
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


async def test_new_session_id_each_login(pool: asyncpg.Pool, redis: Any, user: str) -> None:
    async with make_client(pool, redis) as a, make_client(pool, redis) as b:
        ra, rb = await login(a, user), await login(b, user)
        assert ra.headers["set-cookie"].split(";")[0] != rb.headers["set-cookie"].split(";")[0]
        assert (await a.get("/api/v1/session")).status_code == 200  # first still valid
        assert (await b.post("/api/v1/logout", headers=await csrf(b))).status_code == 204
        assert (await a.get("/api/v1/session")).status_code == 200


async def test_session_endpoint_and_csrf_stable(client: httpx.AsyncClient, user: str) -> None:
    await login(client, user)
    one = (await client.get("/api/v1/session")).json()
    two = (await client.get("/api/v1/session")).json()
    assert one == two and one["principal_id"] == user and one["roles"] == ["approver"]
    assert len(one["csrf_token"]) >= 32


async def test_no_cookie_is_401(client: httpx.AsyncClient) -> None:
    r = await client.get("/api/v1/session")
    assert r.status_code == 401 and r.json()["code"] == "SESSION_INVALID"
    client.cookies.set(COOKIE, "forged")
    r = await client.get("/api/v1/session")
    assert r.status_code == 401 and r.json()["code"] == "SESSION_INVALID"


async def test_logout_revokes(pool: asyncpg.Pool, redis: Any, user: str) -> None:
    async with make_client(pool, redis) as c:
        await login(c, user)
        cookie = c.cookies[COOKIE]
        assert (await c.post("/api/v1/logout", headers=await csrf(c))).status_code == 204
    async with make_client(pool, redis) as stolen:
        stolen.cookies.set(COOKIE, cookie)
        r = await stolen.get("/api/v1/session")
        assert r.status_code == 401 and r.json()["code"] == "SESSION_INVALID"


async def test_password_change_revokes_all(pool: asyncpg.Pool, redis: Any, user: str) -> None:
    async with make_client(pool, redis) as a, make_client(pool, redis) as b:
        await login(a, user)
        await login(b, user)
        r = await a.post(
            "/api/v1/password",
            headers=await csrf(a),
            json={"current_password": PW, "new_password": "a brand new passphrase"},
        )
        assert r.status_code == 204
        for c in (a, b):
            r = await c.get("/api/v1/session")
            assert r.status_code == 401 and r.json()["code"] == "SESSION_INVALID"
        assert (await login(a, user)).status_code == 401  # old password gone
        assert (await login(a, user, "a brand new passphrase")).status_code == 200


async def test_password_change_validation(client: httpx.AsyncClient, user: str) -> None:
    await login(client, user)
    h = await csrf(client)
    r = await client.post(
        "/api/v1/password", headers=h, json={"current_password": PW, "new_password": "short"}
    )
    assert r.status_code == 422 and "short" not in r.text
    r = await client.post(
        "/api/v1/password",
        headers=h,
        json={"current_password": "wrong password!!", "new_password": "a brand new passphrase"},
    )
    assert r.status_code == 403 and r.json()["code"] == "PASSWORD_INVALID"
    assert (await client.get("/api/v1/session")).status_code == 200  # still logged in


async def test_idle_and_absolute_timeout(
    client: httpx.AsyncClient, user: str, pool: asyncpg.Pool
) -> None:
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


async def test_disabled_user_session_dies(
    client: httpx.AsyncClient, user: str, pool: asyncpg.Pool
) -> None:
    await login(client, user)
    await pool.execute("UPDATE principals SET disabled_at = now() WHERE id = $1", user)
    assert (await client.get("/api/v1/session")).status_code == 401
    r = await login(client, user)  # and cannot log in again
    assert r.status_code == 401 and r.json()["code"] == "LOGIN_FAILED"


async def test_non_user_principal_cannot_log_in(
    client: httpx.AsyncClient, user: str, pool: asyncpg.Pool
) -> None:
    await pool.execute("UPDATE principals SET kind = 'service' WHERE id = $1", user)
    assert (await login(client, user)).status_code == 401


async def test_csrf_required(client: httpx.AsyncClient, user: str) -> None:
    await login(client, user)
    good = await csrf(client)
    url = "/api/v1/logout"
    for headers in (
        {},  # no token
        {"X-CSRF-Token": "wrong"},
        {**good, "Origin": "https://evil.test"},
        {**good, "Sec-Fetch-Site": "cross-site"},
    ):
        r = await client.post(url, headers=headers)
        assert r.status_code == 403 and r.json()["code"] == "CSRF_FAILED", headers
    assert (await client.get("/api/v1/session")).status_code == 200  # nothing was logged out
    r = await client.post(url, headers={**good, "Sec-Fetch-Site": "same-origin"})
    assert r.status_code == 204


async def test_login_checks_origin(client: httpx.AsyncClient, user: str) -> None:
    r = await client.post(
        "/api/v1/login",
        json={"username": user, "password": PW},
        headers={"Origin": "https://evil.test"},
    )
    assert r.status_code == 403 and r.json()["code"] == "CSRF_FAILED"


async def test_unknown_and_wrong_identical(client: httpx.AsyncClient, user: str) -> None:
    a = await login(client, "zz-nobody", "whatever password")
    b = await login(client, user, "whatever password")
    assert a.status_code == b.status_code == 401
    assert a.content == b.content and a.json()["code"] == "LOGIN_FAILED"


async def test_lockout_after_five_failures(
    client: httpx.AsyncClient, user: str, pool: asyncpg.Pool
) -> None:
    for _ in range(5):
        assert (await login(client, user, "wrong password!!")).status_code == 401
    r = await login(client, user)  # right password, but locked
    assert r.status_code == 429 and r.json()["code"] == "LOGIN_LOCKED"
    kinds = [
        r["kind"]
        for r in await pool.fetch(
            "SELECT kind FROM auth_events WHERE principal_id=$1 ORDER BY id", user
        )
    ]
    assert kinds == ["login_failed"] * 5 + ["lockout"]


async def test_ip_limit(client: httpx.AsyncClient) -> None:
    for i in range(20):
        assert (await login(client, f"zz-nobody-{i}", "whatever password")).status_code == 401
    r = await login(client, "zz-nobody-x", "whatever password")
    assert r.status_code == 429 and r.json()["code"] == "LOGIN_LOCKED"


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


async def test_user_without_credentials_cannot_log_in(
    client: httpx.AsyncClient, user: str, pool: asyncpg.Pool
) -> None:
    await pool.execute("DELETE FROM user_credentials WHERE principal_id = $1", user)
    r = await login(client, user)
    assert r.status_code == 401 and r.json()["code"] == "LOGIN_FAILED"


async def test_relogin_revokes_the_presented_session(client: httpx.AsyncClient, user: str) -> None:
    await login(client, user)
    old = client.cookies[COOKIE]
    await login(client, user)  # sends the old cookie
    assert client.cookies[COOKIE] != old
    client.cookies.set(COOKIE, old)
    assert (await client.get("/api/v1/session")).status_code == 401
