# ruff: noqa: F811, F401
import asyncio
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


async def pause_a_run(h: Harness, pool: asyncpg.Pool, pw_hash: str) -> str:
    """A web run paused at an approval, then the "old process" is stopped."""
    h.plans.append(PLAN)
    h.fw.results = [ToolCallResult("pending_approval", approval_id="ap_1")]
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
