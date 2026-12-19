# ruff: noqa: F811, F401
import asyncio
import os
import uuid
from typing import Any

import asyncpg
import pytest
from run_fakes import FakeFW, allowed, answer, call

# fixtures and helpers of the run tests are reused as they are
from test_cache_integration import cache, worker
from test_runs_integration import (
    AGENT,
    Harness,
    agent,
    h,
    logged_in,
    make_user,
    quiet,
    row_of,
)
from test_sessions_integration import pool, pw_hash, redis
from warden_api.approval_watch import fail_orphans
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


async def test_paused_runs_survive_an_api_restart(
    h: Harness, pool: asyncpg.Pool, pw_hash: str, agent: str
) -> None:
    """A web run and a service run paused at approvals survive a restart: the sweep leaves them
    open (and fails a run that was mid-step), the watcher is re-armed and, once the firewall's
    record is decided, resumes them by itself with a fresh capability."""
    import httpx
    from warden_common.service_token import mint

    ap_svc = f"ap_zz_{uuid.uuid4().hex[:10]}"
    h.plans.append(PLAN)
    h.fw.results = [ToolCallResult("pending_approval", approval_id=ap_svc)]
    hdr = {"Authorization": f"Bearer {mint(os.environ['WARDEN_SERVICE_SECRET_CLI'], 'cli', 'api')}"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=h.app), base_url="http://api"
    ) as c:  # the :8000 service path shares the sweep, the watcher and the reissue
        r = await c.post("/v1/runs", json={"user": "sec", "query": "send it"}, headers=hdr)
    assert r.json()["status"] == "waiting_approval"
    svc_run = r.json()["run_id"]
    assert await pool.fetchval("SELECT source FROM runs WHERE id=$1", svc_run) == "service"
    ap_web = f"ap_zz_{uuid.uuid4().hex[:10]}"
    run_id = await pause_a_run(h, pool, pw_hash, ap_web)  # then the "old process" is stopped
    midstep = await orphan(pool, agent, "running")  # was executing when the api died
    fw2 = FakeFW([allowed("v9"), allowed("v9")])
    app2, _ = h.rebuild(fw2, 0.1)  # new process: empty capabilities, same checkpoints
    async with app2.router.lifespan_context(app2):  # the startup sweep
        for rid in (run_id, svc_run):
            st = await pool.fetchval("SELECT status::text FROM runs WHERE id=$1", rid)
            assert st in ("waiting_approval", "completed")  # never failed by the sweep
        row = await pool.fetchrow("SELECT status::text s, error FROM runs WHERE id=$1", midstep)
        assert row is not None and (row["s"], row["error"]) == ("failed", "RUN_INTERRUPTED")
        assert app2.state.started.is_set()
        # decided while the api was down: the watcher finds the records in the database
        await seed_approval(pool, run_id, ap_web, "approved")
        await seed_approval(pool, svc_run, ap_svc, "approved")
        assert await wait_status(pool, run_id, "completed") == "completed"
        assert await wait_status(pool, svc_run, "completed") == "completed"
        for _ in range(100):  # the last event follows the status: wait before the app stops
            rows = await pool.fetch(
                "SELECT seq, kind FROM run_events WHERE run_id=$1 ORDER BY seq", run_id
            )
            if len(rows) >= 7:
                break
            await asyncio.sleep(0.05)
    assert sorted(fw2.reissued) == sorted([(run_id, AGENT, "zz-run-a"), (svc_run, AGENT, "sec")])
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
    assert [r["approval_id"] for r in ap] == [ap_web, ap_web]
    assert await pool.fetchval("SELECT count(*) FROM run_events WHERE run_id=$1", svc_run) == 0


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


async def test_restart_keeps_queued_runs_and_fails_running_ones(
    h: Harness, pool: asyncpg.Pool, redis: Any, agent: str, pw_hash: str
) -> None:
    """A restart ends the runs that were executing (never repeated) and keeps the waiting ones:
    Redis is empty after it, `reconcile` refills it from Postgres and the run is then started once."""
    quiet(h)  # the "old process": accepts a run, never starts it
    h.plans[:] = [{"steps": [answer({"literal": "ok"})]}]
    async with logged_in(h, pool, pw_hash, "zz-run-a") as c:
        waiting = (await h.post(c)).json()["run_id"]
    running = await orphan(pool, agent, "running")
    await redis.flushdb()  # the queue lived in the old Redis state
    await pool.execute(
        "UPDATE runs SET queued_at = queued_at - interval '10 s' WHERE id = $1", waiting
    )
    await h.web.state.web_runs.close()

    app, web2 = h.rebuild(h.fw, 3600, False)  # the new process: sweep first, then workers
    await fail_orphans(pool, h.fw.end_run, h.events, None)
    assert (await row_of(pool, running))["error"] == "RUN_INTERRUPTED"
    assert (await row_of(pool, waiting))["s"] == "queued"  # the sweep leaves waiting runs alone
    app.state.started.set()
    web2.state.web_runs.start(app.state.started)
    assert await wait_status(pool, waiting, "completed") == "completed"
    assert (await row_of(pool, waiting))["queued_query"] is None
