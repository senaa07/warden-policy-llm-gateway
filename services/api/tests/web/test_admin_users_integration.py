# ruff: noqa: F811, F401
import json
import uuid
from collections.abc import AsyncIterator
from typing import Any

import asyncpg
import httpx
import pytest
from test_cache_integration import cache, worker
from test_sessions_integration import (
    ORIGIN,
    PW,
    Noclose,
    csrf,
    login,
    pool,
    pw_hash,
    redis,
)
from warden_api.cache import Cache, OutboxWorker, Sealer
from warden_api.web.app import WebSettings, create_browser_app

pytestmark = pytest.mark.integration
NEW_PW = "another long password"


class FakeFirewall:
    """Records the proxied admin calls: (method, path, principal, body)."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str, Any]] = []

    async def approvals_call(self, method: str, path: str, principal: str, body: Any = None) -> Any:
        self.calls.append((method, path, principal, body))
        return {"status": "ok"}


async def scratch(pool: asyncpg.Pool, pw_hash: str, role: str) -> str:
    uid = f"zz-adm-{uuid.uuid4().hex[:8]}"
    await pool.execute(
        "INSERT INTO principals (id, kind, name, attributes) VALUES ($1, 'user', $1, $2::jsonb)",
        uid,
        json.dumps({"roles": [role]}),
    )
    await pool.execute(
        "INSERT INTO user_credentials (principal_id, password_hash) VALUES ($1, $2)", uid, pw_hash
    )
    return uid


@pytest.fixture
async def world(pool: asyncpg.Pool, pw_hash: str) -> AsyncIterator[dict[str, Any]]:
    """A scratch admin and employee. The real admins are disabled for the test so the scratch
    admin is the only enabled one (the LAST_ADMIN rule), then put back exactly as they were."""
    others = await pool.fetch(
        "SELECT id, disabled_at FROM principals WHERE kind = 'user' AND disabled_at IS NULL"
        " AND attributes->'roles' @> '\"admin\"'::jsonb"
    )
    w = {
        "admin": await scratch(pool, pw_hash, "admin"),
        "emp": await scratch(pool, pw_hash, "employee"),
    }
    w["zoe"] = f"zz-zoe-{uuid.uuid4().hex[:8]}"
    await pool.execute(
        "UPDATE principals SET disabled_at = now() WHERE id = ANY($1) AND id <> $2",
        [r["id"] for r in others],
        w["admin"],
    )
    try:
        yield w
    finally:
        await pool.execute(
            "UPDATE principals SET disabled_at = NULL WHERE id = ANY($1)", [r["id"] for r in others]
        )
        ids = [w["admin"], w["emp"], w["zoe"]]
        await pool.execute("DELETE FROM group_members WHERE member_id = ANY($1)", ids)
        await pool.execute("DELETE FROM user_sessions WHERE principal_id = ANY($1)", ids)
        await pool.execute("DELETE FROM user_credentials WHERE principal_id = ANY($1)", ids)
        await pool.execute("DELETE FROM principals WHERE id = ANY($1)", ids)


def new_client(
    pool: asyncpg.Pool, redis: Any, fw: Any, cache: Any = None, sealer: Any = None
) -> httpx.AsyncClient:
    async def get_pool() -> asyncpg.Pool:
        return pool

    app = create_browser_app(
        get_pool, Noclose(redis), fw, WebSettings((ORIGIN,)), cache=cache, sealer=sealer
    )
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("10.0.0.7", 1234)),
        base_url=ORIGIN,
        headers={"Origin": ORIGIN},
    )


async def test_admin_api(pool: asyncpg.Pool, redis: Any, world: dict[str, Any]) -> None:
    fw = FakeFirewall()
    admin, emp, zoe = world["admin"], world["emp"], world["zoe"]
    A = "/api/v1/admin"
    async with (
        new_client(pool, redis, fw) as ca,
        new_client(pool, redis, fw) as ce,
        new_client(pool, redis, fw) as cz,
    ):
        # a non-admin gets 403 on every admin route
        assert (await login(ce, emp)).status_code == 200
        eh = await csrf(ce)
        for method, path, body in [
            ("GET", f"{A}/users", None),
            ("POST", f"{A}/users", {}),
            ("PATCH", f"{A}/users/{emp}", {"roles": ["admin"]}),
            ("POST", f"{A}/users/{emp}/password", {"password": NEW_PW}),
            ("GET", f"{A}/agents", None),
            ("POST", f"{A}/agents/a/restore", {"reason": "x"}),
            ("GET", f"{A}/security-events", None),
            ("GET", f"{A}/auth-events", None),
        ]:
            r = await ce.request(method, path, json=body, headers=eh)
            assert (r.status_code, r.json()["code"]) == (403, "ROLE_REQUIRED"), path

        assert (await login(ca, admin)).status_code == 200
        ah = await csrf(ca)
        ps = redis.pubsub()
        await ps.subscribe("warden:labels")
        await ps.get_message(timeout=1)  # the subscribe ack

        async def labels_published() -> bool:
            m = await ps.get_message(ignore_subscribe_messages=True, timeout=2)
            return bool(m) and m["data"] in (b"changed", "changed")

        # create zoe: she can log in; bad input is refused
        body = {
            "id": zoe,
            "name": "Zoe",
            "email": "zoe@acme.test",
            "roles": ["employee"],
            "groups": ["group:all-staff"],
            "password": PW,
        }
        assert (
            await ca.post(f"{A}/users", json={**body, "password": "short"}, headers=ah)
        ).status_code == 422
        r = await ca.post(f"{A}/users", json={**body, "groups": ["group:nope"]}, headers=ah)
        assert (r.status_code, r.json()["code"]) == (422, "UNKNOWN_GROUP")
        for bad in ("public", "cli", "role:approver"):
            r = await ca.post(f"{A}/users", json={**body, "id": bad}, headers=ah)
            assert r.status_code == 422, bad  # RESERVED_ID, or no match for the id pattern
        r = await ca.post(f"{A}/users", json={**body, "id": "public"}, headers=ah)
        assert r.json()["code"] == "RESERVED_ID"
        r = await ca.post(f"{A}/users", json={**body, "groups": ["group:approvers"]}, headers=ah)
        assert r.json()["code"] == "UNKNOWN_GROUP"  # no such group any more
        r = await ca.post(f"{A}/users", json=body, headers=ah)
        assert r.status_code == 201 and r.json()["groups"] == ["group:all-staff"]
        assert await labels_published()
        assert (await ca.post(f"{A}/users", json=body, headers=ah)).status_code == 409
        assert (await login(cz, zoe)).status_code == 200
        assert any(u["id"] == zoe for u in (await ca.get(f"{A}/users")).json()["users"])

        # the last enabled admin cannot be demoted or disabled; nobody disables themself
        r = await ca.patch(f"{A}/users/{admin}", json={"roles": ["employee"]}, headers=ah)
        assert (r.status_code, r.json()["code"]) == (409, "LAST_ADMIN")
        r = await ca.patch(f"{A}/users/{admin}", json={"disabled": True}, headers=ah)
        assert (r.status_code, r.json()["code"]) == (409, "SELF_DISABLE")
        # a second admin makes the demotion legal
        assert (
            await ca.patch(f"{A}/users/{zoe}", json={"roles": ["admin"]}, headers=ah)
        ).status_code == 200
        r = await ca.patch(f"{A}/users/{admin}", json={"roles": ["employee"]}, headers=ah)
        assert r.status_code == 200
        assert (await ca.get("/api/v1/session")).status_code == 401  # own sessions ended too

        # role change ended zoe's session; disabling emp kills his live session and publishes
        assert (await cz.get("/api/v1/session")).status_code == 401
        assert (await login(ca, zoe)).status_code == 200
        ah = await csrf(ca)
        await labels_published()
        assert (await ce.get("/api/v1/session")).status_code == 200
        r = await ca.patch(f"{A}/users/{emp}", json={"disabled": True}, headers=ah)
        assert r.status_code == 200 and r.json()["disabled"] is True
        assert (await ce.get("/api/v1/session")).status_code == 401
        assert await labels_published()
        assert (await login(ce, emp)).status_code == 401
        r = await ca.patch(f"{A}/users/{emp}", json={"disabled": False}, headers=ah)
        assert r.status_code == 200 and await labels_published()
        r = await ca.patch(f"{A}/users/{emp}", json={"groups": ["group:finance"]}, headers=ah)
        assert r.status_code == 200 and r.json()["groups"] == ["group:finance"]
        assert (await ce.get("/api/v1/session")).status_code == 401  # groups change ends sessions
        assert (await ca.patch(f"{A}/users/{emp}", json={}, headers=ah)).status_code == 422

        # rule-based groups: finance + leadership makes group:finance-leadership appear on its own, shown
        # apart from `groups`; it cannot be set, is kept when other things are saved, and the audit
        # event for the change lists what was gained or lost (ids only)
        r = await ca.patch(
            f"{A}/users/{emp}", json={"groups": ["group:finance", "group:leadership"]}, headers=ah
        )
        assert r.status_code == 200 and r.json()["groups"] == ["group:finance", "group:leadership"]
        assert r.json()["automatic_groups"] == [
            {"id": "group:finance-leadership", "requires": ["group:finance", "group:leadership"]}
        ]
        for payload in (
            {"groups": ["group:finance", "group:leadership", "group:finance-leadership"]},
            {"groups": ["group:finance-leadership"]},
        ):
            r = await ca.patch(f"{A}/users/{emp}", json=payload, headers=ah)
            assert (r.status_code, r.json()["code"]) == (422, "AUTOMATIC_GROUP")
        r = await ca.post(
            f"{A}/users",
            json={**body, "id": "zz-auto1", "groups": ["group:ceo", "group:finance-leadership"]},
            headers=ah,
        )
        assert (r.status_code, r.json()["code"]) == (422, "AUTOMATIC_GROUP")
        r = await ca.patch(f"{A}/users/{emp}", json={"roles": ["employee", "approver"]}, headers=ah)
        assert [g["id"] for g in r.json()["automatic_groups"]] == ["group:finance-leadership"]
        assert "group:finance-leadership" in {
            g["id"]
            for u in (await ca.get(f"{A}/users")).json()["users"]
            for g in u["automatic_groups"]
        }
        r = await ca.patch(f"{A}/users/{emp}", json={"groups": ["group:finance"]}, headers=ah)
        assert r.json()["automatic_groups"] == [] and r.json()["groups"] == ["group:finance"]
        ev = await pool.fetch(
            "SELECT detail FROM auth_events WHERE kind = 'groups_changed' AND principal_id = $1"
            " ORDER BY id DESC LIMIT 2",
            emp,
        )
        d_lost, d_gained = (json.loads(e["detail"]) for e in ev)
        assert (
            d_lost["automatic_lost"] == ["group:finance-leadership"]
            and d_lost["automatic_gained"] == []
        )
        assert d_gained["automatic_gained"] == ["group:finance-leadership"]

        # a group nobody is in (a position between two holders) is still offered and can be given:
        # untick it on the only holder, save, then give it to someone else
        pos = f"group:zz-pos-{emp[-6:]}"
        await pool.execute("INSERT INTO principals (id, kind, name) VALUES ($1, 'group', $1)", pos)
        try:
            r = await ca.patch(f"{A}/users/{emp}", json={"groups": [pos]}, headers=ah)
            assert r.status_code == 200 and r.json()["groups"] == [pos]
            r = await ca.patch(f"{A}/users/{emp}", json={"groups": []}, headers=ah)
            offered = (await ca.get(f"{A}/users")).json()["groups"]
            assert (
                pos in offered and "group:finance-leadership" not in offered
            )  # no member, still listed
            r = await ca.patch(f"{A}/users/{admin}", json={"groups": [pos]}, headers=ah)
            assert r.status_code == 200 and r.json()["groups"] == [pos]
        finally:
            await pool.execute("DELETE FROM group_members WHERE group_id = $1", pos)
            await pool.execute("DELETE FROM principals WHERE id = $1", pos)

        # a publish that keeps failing after the commit is a 503 with a clear code, not a bare 500
        real_publish = redis.publish

        async def down(*_a: Any, **_k: Any) -> int:
            raise ConnectionError("redis down")

        redis.publish = down
        try:
            r = await ca.patch(f"{A}/users/{emp}", json={"groups": ["group:all-staff"]}, headers=ah)
        finally:
            redis.publish = real_publish
        assert (r.status_code, r.json()["code"]) == (503, "LABELS_NOT_REFRESHED")
        assert (await ca.get(f"{A}/users")).status_code == 200  # and the change is saved
        assert (
            await ca.patch(f"{A}/users/{emp}", json={"password": "x"}, headers=ah)
        ).status_code == 422

        # password reset: the new one works, the old does not
        r = await ca.post(f"{A}/users/{emp}/password", json={"password": NEW_PW}, headers=ah)
        assert r.status_code == 204
        assert (await login(ce, emp)).status_code == 401
        assert (await login(ce, emp, NEW_PW)).status_code == 200

        # agents: revoke and restore need a reason and go to the firewall as the session admin
        for action in ("revoke", "restore"):
            r = await ca.post(f"{A}/agents/agent:ops-assistant/{action}", json={}, headers=ah)
            assert r.status_code == 422
            r = await ca.post(
                f"{A}/agents/agent:ops-assistant/{action}", json={"reason": " "}, headers=ah
            )
            assert r.status_code == 422
        assert fw.calls == []
        for action in ("revoke", "restore"):
            r = await ca.post(
                f"{A}/agents/agent:ops-assistant/{action}",
                json={"reason": f"{action} test"},
                headers=ah,
            )
            assert r.status_code == 200
        assert fw.calls == [
            ("POST", "/admin/agents/agent%3Aops-assistant/revoke", zoe, {"reason": "revoke test"}),
            (
                "POST",
                "/admin/agents/agent%3Aops-assistant/restore",
                zoe,
                {"reason": "restore test"},
            ),
        ]
        agents = (await ca.get(f"{A}/agents")).json()["agents"]
        assert any(a["id"] == "agent:ops-assistant" for a in agents)

        # the logs: every mutation is in auth_events, paged newest first
        r = await ca.get(f"{A}/auth-events?limit=200")
        mine = [
            e
            for e in r.json()["events"]
            if zoe in (e["actor_id"], e["principal_id"])
            or admin in (e["actor_id"], e["principal_id"])
            or emp in (e["principal_id"],)
        ]
        kinds = {e["kind"] for e in mine}
        assert {
            "user_created", "role_changed", "groups_changed", "user_disabled", "user_enabled",
            "password_reset", "agent_revoked", "agent_restored",
        } <= kinds  # fmt: skip
        text = json.dumps(r.json())
        assert PW not in text and NEW_PW not in text
        page = (await ca.get(f"{A}/auth-events?limit=2")).json()["events"]
        assert len(page) == 2 and page[0]["id"] > page[1]["id"]
        older = (await ca.get(f"{A}/auth-events?limit=2&before={page[1]['id']}")).json()["events"]
        assert all(e["id"] < page[1]["id"] for e in older)
        assert (await ca.get(f"{A}/auth-events?limit=0")).status_code == 422
        assert "events" in (await ca.get(f"{A}/security-events?limit=5")).json()


async def test_cached_session_follows_admin_changes(
    pool: asyncpg.Pool,
    redis: Any,
    world: dict[str, Any],
    cache: Cache,
    worker: OutboxWorker,
) -> None:
    """Role, disable and group changes refuse the employee's next cached GET at once (the direct
    bump; the worker never runs here) and leave outbox rows for `org` and `sessions`."""
    admin, emp = world["admin"], world["emp"]
    seal = Sealer("test-secret")
    A = "/api/v1/admin"
    async with (
        new_client(pool, redis, FakeFirewall(), cache, seal) as ca,
        new_client(pool, redis, FakeFirewall(), cache, seal) as ce,
    ):
        assert (await login(ca, admin)).status_code == 200
        ah = await csrf(ca)
        for change in (
            {"roles": ["approver"]},
            {"disabled": True},
            {"groups": ["group:finance"]},
        ):
            assert (await login(ce, emp)).status_code == 200
            assert (await ce.get("/api/v1/session")).status_code == 200  # cached
            await pool.execute("DELETE FROM cache_outbox")
            r = await ca.patch(f"{A}/users/{emp}", json=change, headers=ah)
            assert r.status_code == 200, r.text
            topics = {r["topic"] for r in await pool.fetch("SELECT topic FROM cache_outbox")}
            assert {"org", "sessions"} <= topics
            assert (await ce.get("/api/v1/session")).status_code == 401
            if change == {"disabled": True}:
                r = await ca.patch(f"{A}/users/{emp}", json={"disabled": False}, headers=ah)
                assert r.status_code == 200
        assert (await login(ce, emp)).status_code == 200  # in group:finance now
        assert (await ce.get("/api/v1/session")).json()["groups"] == ["group:finance"]
        await pool.execute("DELETE FROM group_members WHERE member_id = $1", emp)
        await cache.bump("org")  # as the worker would for the deleted row
        assert (await ce.get("/api/v1/session")).json()["groups"] == []
