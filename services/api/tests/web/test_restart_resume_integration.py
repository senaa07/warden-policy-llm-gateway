# ruff: noqa: F811, F401
import asyncio
import os
import uuid
from typing import Any

import asyncpg
import pytest
from run_fakes import FakeFW, allowed, answer, call

# fixtures and helpers of the run tests are reused as they are
from test_runs_integration import (
    AGENT,
    Harness,
    agent,
    h,
    logged_in,
    make_user,
)
from test_sessions_integration import pool, pw_hash, redis
from warden_api.firewall_client import ToolCallResult
from warden_common.errors import WardenError

pytestmark = pytest.mark.integration

PLAN = {
    "steps": [
        call("mail.send", {"to": {"literal": "a@b.co"}}, "m"),
        answer({"literal": "Sent."}),
    ]
}


async def pause_a_run(
    h: Harness, pool: asyncpg.Pool, pw_hash: str, approval_id: str = "ap_1"
) -> str:
    """A web run paused at an approval, then the "old process" is stopped."""
    h.plans.append(PLAN)
    h.fw.results = [ToolCallResult("pending_approval", approval_id=approval_id)]
    async with logged_in(h, pool, pw_hash, "zz-run-a") as c:
        run_id = (await h.post(c)).json()["run_id"]
        for _ in range(100):
            st = await pool.fetchval("SELECT status::text FROM runs WHERE id=$1", run_id)
            if st == "waiting_approval":
                break
            await asyncio.sleep(0.05)
        assert st == "waiting_approval"
    await h.idle()
    await h.web.state.web_runs.worker.close()
    await h.app.state.watcher.close()
    return str(run_id)


async def orphan(pool: asyncpg.Pool, agent: str, status: str) -> str:
    rid = f"run_zz_{uuid.uuid4().hex[:10]}"
    await pool.execute(
        "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, mode, source, status)"
        " VALUES ($1, $2, 'sec', '\\x00', 'warden', 'web', $3::run_status)",
        rid,
        agent,
        status,
    )
    return rid


async def test_paused_run_survives_an_api_restart(
    h: Harness, pool: asyncpg.Pool, pw_hash: str, agent: str
) -> None:
    run_id = await pause_a_run(h, pool, pw_hash)
    midstep = await orphan(pool, agent, "running")  # was executing when the api died
    fw2 = FakeFW([allowed("v9")])
    app2, _ = h.rebuild(fw2)  # new process: empty capabilities, same checkpoints
    async with app2.router.lifespan_context(app2):  # the startup sweep
        assert (
            await pool.fetchval("SELECT status::text FROM runs WHERE id=$1", run_id)
            == "waiting_approval"
        )
        row = await pool.fetchrow("SELECT status::text s, error FROM runs WHERE id=$1", midstep)
        assert row is not None and (row["s"], row["error"]) == ("failed", "RUN_INTERRUPTED")
        assert app2.state.watcher.active() == 1  # re-armed for the pending approval
        assert app2.state.started.is_set()
        # dana approved: what the watcher calls once the firewall's record is decided
        out = await app2.state.run_service.resume_run(run_id, "ap_1", "approved")
    assert out["status"] == "completed"
    assert fw2.reissued == [(run_id, AGENT, "zz-run-a")]
    rows = await pool.fetch("SELECT seq, kind FROM run_events WHERE run_id=$1 ORDER BY seq", run_id)
    assert [r["seq"] for r in rows] == list(range(1, 8))
    assert [r["kind"] for r in rows] == [
        "plan",
        "step_decided",
        "approval_requested",
        "approval_decided",
        "step_result",
        "answer",
        "run_ended",
    ]
    ap = await pool.fetch(
        "SELECT approval_id FROM run_events WHERE run_id=$1 AND kind LIKE 'approval_%' ORDER BY seq",
        run_id,
    )
    assert [r["approval_id"] for r in ap] == ["ap_1", "ap_1"]


async def test_refused_reissue_fails_the_run_with_the_firewalls_code(
    h: Harness, pool: asyncpg.Pool, pw_hash: str
) -> None:
    run_id = await pause_a_run(h, pool, pw_hash)
    fw2 = FakeFW([])
    fw2.reissue_error = WardenError("AGENT_SUSPENDED", "agent is suspended", 403)
    app2, _ = h.rebuild(fw2)
    async with app2.router.lifespan_context(app2):
        with pytest.raises(WardenError) as e:
            await app2.state.run_service.resume_run(run_id, "ap_1", "approved")
    assert e.value.code == "AGENT_SUSPENDED"
    row = await pool.fetchrow(
        "SELECT status::text s, error, ended_at FROM runs WHERE id=$1", run_id
    )
    assert row is not None and (row["s"], row["error"]) == ("failed", "AGENT_SUSPENDED")
    assert row["ended_at"] is not None and fw2.ended == [run_id]  # the firewall run is ended too
    last = await pool.fetchrow(
        "SELECT kind, decision, code FROM run_events WHERE run_id=$1 ORDER BY seq DESC LIMIT 1",
        run_id,
    )
    assert last is not None
    assert (last["kind"], last["decision"], last["code"]) == (
        "run_ended",
        "failed",
        "AGENT_SUSPENDED",
    )


async def seed_approval(pool: asyncpg.Pool, run_id: str, approval_id: str, status: str) -> None:
    """The firewall's record of an approval of this run (what the watcher polls). The rows it
    hangs on (tool server/definition, a policy decision) are append-only or shared: fixed ids."""
    await pool.execute(
        "INSERT INTO tool_servers (id, name, transport, image_digest, sandbox_profile_id, owner_id)"
        " VALUES ('zz-web-srv', 'zz-web-srv', 'streamable_http', 'sha256:x', 'tool-readonly', 'sec')"
        " ON CONFLICT DO NOTHING"
    )
    await pool.execute(
        "INSERT INTO tool_definitions (id, server_id, tool_name, version, description, input_schema,"
        " definition_sha256, risk) VALUES ('zz-web-def', 'zz-web-srv', 'mail.send', 1, 'd', '{}',"
        " '\\x01', 'high') ON CONFLICT DO NOTHING"
    )
    tc = f"tc_{approval_id}"
    await pool.execute(
        "INSERT INTO tool_calls (id, run_id, step_index, tool_definition_id, args_refs, status)"
        " VALUES ($1, $2, 1, 'zz-web-def', '{}', 'pending_approval')",
        tc,
        run_id,
    )
    did = await pool.fetchval(
        "INSERT INTO policy_decisions (run_id, tool_call_id, stage, effect, reasons,"
        " policy_bundle_sha, input_sha256, input_redacted, latency_us, chain_seq, row_hash)"
        " VALUES ($1, $2, 'S6', 'require_approval', '{}', '\\x00', '\\x00', '{}', 0, 1, '\\x00')"
        " RETURNING id",
        run_id,
        tc,
    )
    await pool.execute(
        "INSERT INTO approvals (id, tool_call_id, decision_id, requested_from, status,"
        " shown_provenance, expires_at, decided_by, decided_at)"
        " VALUES ($1, $2, $3, 'role:approver', $4::approval_status, '{}',"
        " now() + interval '10 minutes', CASE WHEN $4 = 'pending' THEN NULL ELSE 'sec' END,"
        " CASE WHEN $4 = 'pending' THEN NULL ELSE now() END)",
        approval_id,
        tc,
        did,
        status,
    )


async def wait_status(pool: asyncpg.Pool, run_id: str, want: str) -> str:
    st = ""
    for _ in range(100):
        st = await pool.fetchval("SELECT status::text FROM runs WHERE id=$1", run_id)
        if st == want:
            break
        await asyncio.sleep(0.1)
    return str(st)


async def test_watcher_polls_the_approval_record_after_a_restart(
    h: Harness, pool: asyncpg.Pool, pw_hash: str
) -> None:
    """The re-armed watcher finds the approval in the database and resumes the run by itself."""
    ap = f"ap_zz_{uuid.uuid4().hex[:10]}"
    run_id = await pause_a_run(h, pool, pw_hash, ap)
    await seed_approval(pool, run_id, ap, "approved")  # decided while the api was down
    fw2 = FakeFW([allowed("v9")])
    app2, _ = h.rebuild(fw2, 0.1)
    async with app2.router.lifespan_context(app2):
        assert await wait_status(pool, run_id, "completed") == "completed"
    assert fw2.reissued == [(run_id, AGENT, "zz-run-a")]
    kinds = [
        r["kind"]
        for r in await pool.fetch(
            "SELECT kind FROM run_events WHERE run_id=$1 ORDER BY seq", run_id
        )
    ]
    assert kinds[-3:] == ["step_result", "answer", "run_ended"]


async def test_a_paused_service_run_survives_too(h: Harness, pool: asyncpg.Pool) -> None:
    """The :8000 service path shares the sweep, the watcher and the reissue."""
    import httpx
    from warden_common.service_token import mint

    ap = f"ap_zz_{uuid.uuid4().hex[:10]}"
    h.plans.append(PLAN)
    h.fw.results = [ToolCallResult("pending_approval", approval_id=ap)]
    hdr = {"Authorization": f"Bearer {mint(os.environ['WARDEN_SERVICE_SECRET_CLI'], 'cli', 'api')}"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=h.app), base_url="http://api"
    ) as c:
        r = await c.post("/v1/runs", json={"user": "sec", "query": "send it"}, headers=hdr)
    assert r.json()["status"] == "waiting_approval"
    run_id = r.json()["run_id"]
    assert await pool.fetchval("SELECT source FROM runs WHERE id=$1", run_id) == "service"
    await h.app.state.watcher.close()  # the old process dies
    await seed_approval(pool, run_id, ap, "approved")
    fw2 = FakeFW([allowed("v9")])
    app2, _ = h.rebuild(fw2, 0.1)
    async with app2.router.lifespan_context(app2):
        assert await wait_status(pool, run_id, "completed") == "completed"
    assert fw2.reissued == [(run_id, AGENT, "sec")]
    assert await pool.fetchval("SELECT count(*) FROM run_events WHERE run_id=$1", run_id) == 0
