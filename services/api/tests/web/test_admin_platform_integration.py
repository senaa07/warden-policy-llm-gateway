# ruff: noqa: F811, F401
import base64
import json
from dataclasses import replace
from typing import Any

import asyncpg
import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import SecretStr
from test_admin_users_integration import new_client, world
from test_cache_integration import cache, worker
from test_sessions_integration import csrf, login, pool, pw_hash, redis
from warden_api.cache import TOPICS, Cache, OutboxWorker, Sealer
from warden_common.errors import WardenError
from warden_gateway.usage_cap import UsageCap
from warden_tools.creds import verify

pytestmark = pytest.mark.integration
A = "/api/v1/admin"
PIN = {"definition_sha256": "a" * 64, "annotation_sha256": "b" * 64}


class FakeFirewall:
    """Answers the proxied admin calls and records (method, path, principal, body)."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str, Any]] = []

    async def approvals_call(self, method: str, path: str, principal: str, body: Any = None) -> Any:
        self.calls.append((method, path, principal, body))
        if path.endswith("/activate") and body == {"version": "9.9.9"}:
            raise WardenError("POLICY_VERSION_NOT_FOUND", "no stored bundle", 404)
        if path.endswith("/approve") and body["definition_sha256"] == "0" * 64:
            raise WardenError("TOOL_CHANGED", "changed since you reviewed it", 409)
        if path.endswith("/diff"):
            return {
                "id": "t1",
                "definition_sha256": "a" * 64,
                "annotation_sha256": "b" * 64,
                "previous": {"id": "t0", "version": 1, "status": "approved"},
                "changes": [{"field": "description", "old": "a", "new": "b"}],
            }
        if path.startswith("/admin/audit/verify"):
            return {"ok": True}
        return {"status": "ok"}


async def test_admin_platform(pool: asyncpg.Pool, redis: Any, world: dict[str, Any]) -> None:
    fw = FakeFirewall()
    admin, emp = world["admin"], world["emp"]
    probes: list[str] = []

    def probe(request: httpx.Request) -> httpx.Response:
        probes.append(str(request.url))
        return httpx.Response(503 if "gateway" in request.url.host else 200)

    async with new_client(pool, redis, fw) as ca, new_client(pool, redis, fw) as ce:
        ca._transport.app.state.health_transport = httpx.MockTransport(probe)  # type: ignore[attr-defined]
        # an employee gets 403 on every route
        assert (await login(ce, emp)).status_code == 200
        eh = await csrf(ce)
        for method, path, body in [
            ("GET", f"{A}/tools", None),
            ("POST", f"{A}/tools/sync", {}),
            ("GET", f"{A}/tools/t1/diff", None),
            ("POST", f"{A}/tools/t1/approve", PIN),
            ("GET", f"{A}/policies", None),
            ("POST", f"{A}/policies/ops-assistant/activate", {"version": "1.0.0"}),
            ("GET", f"{A}/audit/verify", None),
            ("GET", f"{A}/usage", None),
            ("GET", f"{A}/health", None),
            ("GET", f"{A}/settings/chat_planner", None),
            ("PUT", f"{A}/settings/chat_planner", {"value": "claude"}),
        ]:
            r = await ce.request(method, path, json=body, headers=eh)
            assert (r.status_code, r.json()["code"]) == (403, "ROLE_REQUIRED"), path
        assert fw.calls == []

        assert (await login(ca, admin)).status_code == 200
        ah = await csrf(ca)

        # tools: sync, diff and approve go to the firewall as the session admin
        assert (await ca.get(f"{A}/tools?server=mail")).status_code == 200
        assert (
            await ca.post(f"{A}/tools/sync", json={"server": "mail"}, headers=ah)
        ).status_code == 200
        r = await ca.get(f"{A}/tools/t1/diff")
        assert r.json()["changes"][0]["field"] == "description"
        # the approve call carries the hashes the diff returned and nothing else
        shown = {k: r.json()[k] for k in PIN}
        assert (await ca.post(f"{A}/tools/t1/approve", json=shown, headers=ah)).status_code == 200
        for bad in ({}, {**PIN, "approved_by": "sec"}, {"definition_sha256": "xyz"}):
            r = await ca.post(f"{A}/tools/t1/approve", json=bad, headers=ah)
            assert r.status_code == 422  # no pin, a bad pin, or a body field naming the approver
        r = await ca.post(f"{A}/tools/t1/approve", json={"definition_sha256": "0" * 64}, headers=ah)
        assert (r.status_code, r.json()["code"]) == (409, "TOOL_CHANGED")
        assert [(m, p, who) for m, p, who, _ in fw.calls] == [
            ("GET", "/admin/tools?server=mail", admin),
            ("POST", "/admin/tools/sync?server=mail", admin),
            ("GET", "/admin/tools/t1/diff", admin),
            ("POST", "/admin/tools/t1/approve", admin),
            ("POST", "/admin/tools/t1/approve", admin),
        ]

        # policy: the list comes from policy_bundles; an unknown version is the firewall's code
        r = await ca.get(f"{A}/policies")
        rows = r.json()["policies"]
        assert rows and set(rows[0]) == {"name", "version", "status", "sha256", "activated_at"}
        assert all(int(p["sha256"] or "0", 16) >= 0 for p in rows)  # hex text, not bytes
        r = await ca.post(
            f"{A}/policies/ops-assistant/activate", json={"version": "9.9.9"}, headers=ah
        )
        assert (r.status_code, r.json()["code"]) == (404, "POLICY_VERSION_NOT_FOUND")
        r = await ca.post(
            f"{A}/policies/ops-assistant/activate", json={"version": "1.0.0"}, headers=ah
        )
        assert r.status_code == 200
        assert fw.calls[-1] == (
            "POST", "/admin/policy/ops-assistant/activate", admin, {"version": "1.0.0"}
        )  # fmt: skip

        # audit verify passes the firewall's answer through
        assert (await ca.get(f"{A}/audit/verify?run_id=run_x")).json() == {"ok": True}
        assert [c[1] for c in fw.calls][-1] == "/admin/audit/verify?run_id=run_x"

        # usage: the gateway cap's own records, four integers
        cap = UsageCap(redis, 50, 500000)
        try:
            await cap.record(120)
            await cap.record(30)
            u = (await ca.get(f"{A}/usage")).json()
            assert set(u) == {"calls_5h", "max_calls_5h", "tokens_day", "max_tokens_day"}
            assert all(isinstance(v, int) for v in u.values())
            assert u["calls_5h"] >= 2 and u["tokens_day"] >= 150 and u["max_calls_5h"] == 50
        finally:
            await redis.delete("warden:claude:calls")
            await redis.delete(*[k async for k in redis.scan_iter("warden:claude:tokens:*")])

        # health: one word per service, no detail
        assert (await ca.get(f"{A}/health")).json() == {
            "model_serving": "ok",
            "gateway": "down",
            "firewall": "ok",
        }

        # planner setting: local by default, only local|claude are accepted
        try:
            assert (await ca.get(f"{A}/settings/chat_planner")).json()["value"] == "local"
            r = await ca.put(f"{A}/settings/chat_planner", json={"value": "gpt"}, headers=ah)
            assert (r.status_code, r.json()["code"]) == (422, "BAD_REQUEST")
            r = await ca.put(f"{A}/settings/chat_planner", json={"value": "claude"}, headers=ah)
            assert r.status_code == 200
            got = (await ca.get(f"{A}/settings/chat_planner")).json()
            assert (got["value"], got["updated_by"]) == ("claude", admin)
        finally:
            await pool.execute(
                "UPDATE settings SET value = '\"local\"', updated_by = NULL WHERE key = 'chat_planner'"
            )

        # demo reset: admin only; the backend gets a 60 s token that verifies with the verify key
        # and only for scope demo.reset; a failing backend is 502 and records nothing
        seen: list[httpx.Request] = []
        answer = {"code": 200}

        def backend(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            return httpx.Response(answer["code"], json={"status": "reset"})

        sk = Ed25519PrivateKey.generate()
        state = ca._transport.app.state  # type: ignore[attr-defined]
        state.health_transport = httpx.MockTransport(backend)
        state.settings = replace(
            state.settings,
            demo_reset_signing_key=SecretStr(base64.b64encode(sk.private_bytes_raw()).decode()),
        )
        vk = base64.b64encode(sk.public_key().public_bytes_raw()).decode()
        assert "demo_reset_signing_key=SecretStr('**********')" in repr(state.settings)
        assert (await ce.post(f"{A}/demo/reset", headers=eh)).json()["code"] == "ROLE_REQUIRED"
        r = await ca.post(f"{A}/demo/reset")
        assert (r.status_code, r.json()["code"]) == (403, "CSRF_FAILED") and not seen
        assert (await ca.post(f"{A}/demo/reset", headers=ah)).json() == {"status": "reset"}
        assert seen[0].url.path == "/demo/reset"
        token = seen[0].headers["authorization"].removeprefix("Bearer ")
        assert verify(token, "demo.reset", key=vk) == "warden-api-demo@acme.test"
        n = "SELECT count(*) FROM auth_events WHERE kind = 'demo_reset' AND actor_id = $1"
        assert await pool.fetchval(n, admin) == 1
        good = state.settings
        state.settings = replace(good, demo_reset_signing_key=SecretStr("not-a-key"))
        r = await ca.post(f"{A}/demo/reset", headers=ah)
        assert (r.status_code, r.json()["code"]) == (503, "DEMO_RESET_DISABLED")
        state.settings = good
        answer["code"] = 500
        r = await ca.post(f"{A}/demo/reset", headers=ah)
        assert (r.status_code, r.json()["code"]) == (502, "DEMO_RESET_FAILED")
        assert await pool.fetchval(n, admin) == 1

        # every change is in auth_events, with the session admin as actor
        kinds = {
            e["kind"]
            for e in (await ca.get(f"{A}/auth-events?limit=200")).json()["events"]
            if e["actor_id"] == admin
        }
        assert {"tools_synced", "tool_approved", "policy_activated", "setting_changed"} <= kinds
        assert "demo_reset" in kinds


async def test_admin_cache_routes(
    pool: asyncpg.Pool,
    redis: Any,
    world: dict[str, Any],
    cache: Cache,
    worker: OutboxWorker,
) -> None:
    admin, emp = world["admin"], world["emp"]
    seal = Sealer("test-secret")
    async with (
        new_client(pool, redis, FakeFirewall(), cache, seal) as ca,
        new_client(pool, redis, FakeFirewall(), cache, seal) as ce,
    ):
        assert (await login(ce, emp)).status_code == 200
        eh = await csrf(ce)
        for method, path in [("GET", f"{A}/cache"), ("POST", f"{A}/cache/clear")]:
            r = await ce.request(method, path, headers=eh)
            assert (r.status_code, r.json()["code"]) == (403, "ROLE_REQUIRED"), path
        assert (await login(ca, admin)).status_code == 200
        ah = await csrf(ca)
        r = await ca.get(f"{A}/cache")
        body = r.json()
        assert r.status_code == 200 and set(body) == {
            "enabled", "worker_healthy", "outbox_rows", "entries", "memory_bytes", "hits",
            "misses", "answers", "running", "waiting", "parked", "stages", "limits",
        }  # fmt: skip
        assert body["enabled"] and body["worker_healthy"] is True
        assert body["entries"] >= 1 and body["memory_bytes"] > 0  # the sessions just cached
        assert body["running"] is None  # this app has no run service
        # answer numbers are only about saved answers: a session hit (and the sessions, groups and
        # generations in the cache) changes none of them
        assert body["answers"] == {"saved": 0, "hits": 0, "misses": 0, "similar": 0}
        assert (await ca.get("/api/v1/session")).status_code == 200  # served from the session cache
        snap = await cache.snapshot(TOPICS)
        assert snap is not None and await cache.put("ans:test", b"x", snap, 60)
        cache.answer_hits, cache.answer_misses = 2, 1
        b2 = (await ca.get(f"{A}/cache")).json()
        assert b2["answers"] == {"saved": 1, "hits": 2, "misses": 1, "similar": 0}
        assert b2["entries"] > b2["answers"]["saved"]  # every key, not only answers
        assert set(body["limits"]) == {
            "run_limit", "run_window_s", "in_flight_max", "queue_max", "answer_ttl_s",
        }  # fmt: skip
        for word in (admin, emp, "sess:", "gen:"):
            assert word not in r.text  # no key names or user ids

        # clear: a write (CSRF), audited, moves every generation, leaves the main Redis and the
        # sessions alone
        assert (await ca.post(f"{A}/cache/clear")).status_code == 403
        main_keys = sorted(await redis.keys("*"))
        gens = await cache._r.mget(*[f"gen:{t}" for t in sorted(TOPICS)])
        assert (await ca.post(f"{A}/cache/clear", headers=ah)).json() == {"cleared": True}
        after = await cache._r.mget(*[f"gen:{t}" for t in sorted(TOPICS)])
        assert all(a != b for a, b in zip(after, gens, strict=True))  # every topic moved on
        assert await cache.get("sess:x", ["org"]) is None
        assert sorted(await redis.keys("*")) == main_keys
        assert (await ce.get("/api/v1/session")).status_code == 200  # nobody is signed out
        n = await pool.fetchval(
            "SELECT count(*) FROM auth_events WHERE kind = 'cache_cleared' AND actor_id = $1", admin
        )
        assert n == 1

        # the cache Redis is down: still answers, with nulls for what only it knows
        down = Cache("redis://127.0.0.1:1/0")
        ca._transport.app.state.cache = down  # type: ignore[attr-defined]
        r = await ca.get(f"{A}/cache")
        body = r.json()
        assert r.status_code == 200 and body["enabled"] is True
        assert body["worker_healthy"] is None and body["entries"] is None
        assert body["memory_bytes"] is None
        assert isinstance(body["outbox_rows"], int)
        r = await ca.post(f"{A}/cache/clear", headers=ah)
        assert (r.status_code, r.json()["code"]) == (503, "CACHE_UNAVAILABLE")
        await down.close()
