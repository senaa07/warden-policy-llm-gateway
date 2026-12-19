# ruff: noqa: F811, F401
import asyncio
import json
import uuid
from typing import Any

import asyncpg
import httpx
import pytest
from run_fakes import allowed, seed_approval
from test_cache_integration import cache, worker
from test_restart_resume_integration import wait_status
from test_runs_integration import CANARY, Harness, agent, h, make_user
from test_sessions_integration import ORIGIN, csrf, login, pool, pw_hash, redis
from warden_api.firewall_client import ToolCallResult
from warden_api.web.notices import STREAM
from warden_common.errors import WardenError

pytestmark = pytest.mark.integration
PLAN = {
    "steps": [
        {
            "id": "s_m",
            "op": "call",
            "tool": "mail.send",
            "args": {"to": {"literal": "a@b.co"}},
            "out": "m",
        },
        {"id": "a1", "op": "answer", "parts": [{"literal": "Sent."}]},
    ]
}


def firewall_stand_in(pool: asyncpg.Pool) -> Any:
    """What the firewall's approval routes do for the api: approver gate, list, four-eyes, decide."""

    async def call(
        method: str, path: str, principal: str, body: dict[str, Any] | None = None
    ) -> Any:
        roles = await pool.fetchval(
            "SELECT attributes->'roles' FROM principals WHERE id=$1", principal
        )
        if "approver" not in json.loads(roles or "[]"):
            raise WardenError("APPROVER_REQUIRED", "principal is not an approver", 403)
        if method == "GET":
            rows = await pool.fetch(
                "SELECT a.id, a.status::text AS status FROM approvals a WHERE a.id LIKE 'ap_zz_%' ORDER BY a.id"
            )
            return {"approvals": [dict(r) for r in rows if r["status"] == path.split("=")[1]]}
        ap = path.split("/")[3]
        owner = await pool.fetchval(
            "SELECT r.user_id FROM approvals a JOIN tool_calls t ON t.id=a.tool_call_id"
            " JOIN runs r ON r.id=t.run_id WHERE a.id=$1",
            ap,
        )
        if owner == principal:
            raise WardenError(
                "FOUR_EYES_REQUIRED", "the user of the run cannot decide this approval", 403
            )
        assert body is not None and set(body) == {"decision", "comment"}
        await pool.execute(
            "UPDATE approvals SET status='approved', decided_by=$2, decided_at=now() WHERE id=$1",
            ap,
            principal,
        )
        return {"id": ap, "status": "approved"}

    return call


async def test_approvals_flow(h: Harness, pool: asyncpg.Pool, redis: Any, pw_hash: str) -> None:
    await redis.delete(STREAM)
    h.fw.approvals_call = firewall_stand_in(pool)  # type: ignore[method-assign]
    ap1, ap2 = (f"ap_zz_{uuid.uuid4().hex[:10]}" for _ in range(2))
    h.fw.results = [
        ToolCallResult("pending_approval", approval_id=ap1),
        allowed("v9"),
        ToolCallResult("pending_approval", approval_id=ap2),
    ]
    h.plans.append(PLAN)
    app, web = h.rebuild(h.fw, 0.1)  # a watcher that polls fast
    app.state.started.set()
    for uid in ("zz-run-a", "zz-dana"):
        await make_user(pool, pw_hash, uid)
    await pool.execute(
        "UPDATE principals SET attributes = '{\"roles\": [\"approver\"]}' WHERE id='zz-dana'"
    )

    def client() -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=web, client=("10.0.0.7", 1234)),
            base_url=ORIGIN,
            headers={"Origin": ORIGIN},
        )

    async def start(c: httpx.AsyncClient, ap: str) -> str:
        h.gate.clear()  # hold the planner until the firewall's approval record exists
        run_id = (await c.post("/api/v1/runs", json={"query": "q"}, headers=await csrf(c))).json()[
            "run_id"
        ]
        await seed_approval(pool, run_id, ap, "pending")
        h.gate.set()
        assert await wait_status(pool, run_id, "waiting_approval") == "waiting_approval"
        return str(run_id)

    async with client() as emp, client() as dana:
        assert (await login(emp, "zz-run-a")).status_code == 200
        assert (await login(dana, "zz-dana")).status_code == 200
        run1 = await start(emp, ap1)

        r = await emp.get("/api/v1/approvals")  # an employee has no inbox
        assert (r.status_code, r.json()["code"]) == (403, "ROLE_REQUIRED")
        r = await dana.get("/api/v1/approvals?status=pending")
        assert r.status_code == 200 and ap1 in [a["id"] for a in r.json()["approvals"]]
        assert (await dana.get("/api/v1/approvals?status=bogus")).status_code == 422

        decide = f"/api/v1/approvals/{ap1}/decide"
        bad = await dana.post(
            decide, json={"decision": "approve", "principal": "zz-run-a"}, headers=await csrf(dana)
        )
        assert (bad.status_code, bad.json()["code"]) == (422, "BAD_REQUEST")
        r = await dana.post(
            decide, json={"decision": "approve", "comment": "ok"}, headers=await csrf(dana)
        )
        assert r.status_code == 200 and r.json()["status"] == "approved"
        assert await wait_status(pool, run1, "completed") == "completed"
        assert "approval_decided" in await h.kinds(run1)

        # dana's own run: the firewall's four-eyes refusal reaches the browser unchanged
        await start(dana, ap2)
        r = await dana.post(
            f"/api/v1/approvals/{ap2}/decide",
            json={"decision": "approve"},
            headers=await csrf(dana),
        )
        assert (r.status_code, r.json()["code"]) == (403, "FOUR_EYES_REQUIRED")

    raw = [f[b"notice"].decode() for _, f in await redis.xrange(STREAM)]
    assert len(raw) == 2
    for item in raw:
        assert set(json.loads(item)) == {
            "approval_id",
            "tool",
            "requester",
            "risk_tier",
            "inbox_path",
        }
        assert CANARY not in item and "a@b.co" not in item
    assert json.loads(raw[0]) == {
        "approval_id": ap1,
        "tool": "mail.send",
        "requester": "zz-run-a",
        "risk_tier": "high",
        "inbox_path": f"/approvals/{ap1}",
    }
    await redis.delete(STREAM)
