# ruff: noqa: F811, F401
import asyncio
import os
import uuid
from typing import Any

import asyncpg
import pytest
from run_fakes import FakeFW, allowed, answer, call, seed_approval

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
from warden_api.cache import Sealer
from warden_api.capability_store import RedisCapabilities
from warden_api.firewall_client import RunStart, ToolCallResult
from warden_api.run_leases import RedisRunLeases, RunLeases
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
    h.fw.results = [ToolCallResult("pending_approval", approval_id=approval_id, kind="approver")]
    async with logged_in(h, pool, pw_hash, "zz-run-a") as c:
        run_id = (await h.post(c)).json()["run_id"]
        for _ in range(100):
            st = await pool.fetchval("SELECT status::text FROM runs WHERE id=$1", run_id)
            if st == "waiting_approval":
                break
            await asyncio.sleep(0.05)
        assert st == "waiting_approval"
    await h.idle()
    h.web.state.web_runs.kill()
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
    h.fw.results = [ToolCallResult("pending_approval", approval_id=ap_svc, kind="approver")]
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
    fw2.pool = pool
    leases = RunLeases()
    leases.ttl_s = 0.2  # a run ends after two looks this far apart
    # new process: empty capabilities, same checkpoints
    app2, _ = h.rebuild(fw2, 0.1, leases=leases, sweep_s=0.1)
    async with app2.router.lifespan_context(app2):  # the startup sweep
        for rid in (run_id, svc_run):
            st = await pool.fetchval("SELECT status::text FROM runs WHERE id=$1", rid)
            assert st in ("waiting_approval", "completed")  # never failed by the sweep
        assert await wait_status(pool, midstep, "failed") == "failed"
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
            if len(rows) >= 10:
                break
            await asyncio.sleep(0.05)
    assert sorted(fw2.reissued) == sorted([(run_id, AGENT, "zz-run-a"), (svc_run, AGENT, "sec")])
    assert [r["seq"] for r in rows] == list(range(1, 11))
    assert [r["kind"] for r in rows] == [
        "working",  # "Planning"
        "plan",
        "working",  # "Checking and calling mail.send"
        "step_decided",
        "approval_requested",
        "approval_decided",
        "working",  # the resubmit after the approval is a step of its own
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
    ap = f"ap_zz_{uuid.uuid4().hex[:10]}"
    run_id = await pause_a_run(h, pool, pw_hash, ap)
    await seed_approval(pool, run_id, ap, "approved")
    fw2 = FakeFW([])
    fw2.pool = pool
    fw2.reissue_error = WardenError("AGENT_SUSPENDED", "agent is suspended", 403)
    app2, _ = h.rebuild(fw2)
    async with app2.router.lifespan_context(app2):
        # the resume is a step: that step asks for the capability and ends the run on the refusal
        await app2.state.run_service.resume_run(run_id, ap, "approved")
        assert await wait_status(pool, run_id, "failed") == "failed"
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


class RevokingFW(FakeFW):
    """Tokens as the real firewall treats them: a new one revokes all earlier ones of the run."""

    def __init__(self, results: list[ToolCallResult]) -> None:
        super().__init__(results)
        self.current: dict[str, str] = {}
        self.used: list[str] = []  # tokens of the calls that were accepted
        self.refused = 0
        self.gate: asyncio.Event | None = None  # holds a call while the test looks around

    def _mint(self, run_id: str) -> str:
        self.current[run_id] = f"cap-{uuid.uuid4().hex}"
        return self.current[run_id]

    async def start_run(self, run_id: str, agent_id: str, user_id: str, query: str) -> RunStart:
        return RunStart(self._mint(run_id), "v_query")

    async def reissue_capability(self, run_id: str, agent_id: str, user_id: str) -> str:
        await super().reissue_capability(run_id, agent_id, user_id)
        return self._mint(run_id)

    async def toolcall(self, run_id: str, *args: Any, **kwargs: Any) -> ToolCallResult:
        capability = args[3]
        if capability != self.current[run_id]:
            self.refused += 1
            return ToolCallResult("blocked", code="CAPABILITY_REVOKED", safe_message="revoked")
        self.used.append(capability)
        if self.gate is not None:
            await self.gate.wait()
        return await super().toolcall(run_id, *args, **kwargs)


def pending(approval_id: str) -> ToolCallResult:
    return ToolCallResult("pending_approval", approval_id=approval_id, kind="approver")


def two_copies(
    h: Harness, fw: RevokingFW, redis: Any, ttl_s: float = 30
) -> tuple[Any, Any, RedisCapabilities]:
    """Two instances of the api on one database and one Redis (no watcher polls, no broker)."""
    store = RedisCapabilities(redis, Sealer("s"))
    apps = [
        h.rebuild(
            fw,
            start_workers=False,
            leases=RedisRunLeases(lambda: redis, ttl_s),
            capabilities=store,
            sweep_s=ttl_s / 3,
        )[0]
        for _ in range(2)
    ]
    return apps[0], apps[1], store


async def test_copies_share_one_capability_and_one_winner_per_resume(
    h: Harness, pool: asyncpg.Pool, redis: Any
) -> None:
    ap1, ap2 = (f"ap_zz_{uuid.uuid4().hex[:10]}" for _ in range(2))
    fw = RevokingFW([pending(ap1), allowed("v1"), pending(ap2), allowed("v2")])
    fw.pool = pool
    a, b, store = two_copies(h, fw, redis)
    h.plans.append(
        {
            "steps": [
                call("mail.send", {"to": {"literal": "a@b.co"}}, "m1"),
                call("mail.send", {"to": {"literal": "c@d.co"}}, "m2"),
                answer({"literal": "Sent."}),
            ]
        }
    )
    run_id = (await a.state.run_service.create("sec", "send it", "local"))["run_id"]
    key = f"warden:cap:{run_id}"
    blob = await redis.get(key)
    assert blob and fw.current[run_id].encode() not in blob  # sealed
    assert 0 < await redis.ttl(key) <= 600

    await seed_approval(pool, run_id, ap1, "approved")
    await redis.delete(key)  # it expired while the run waited: B asks for one, A's is dead
    out = await b.state.run_service.resume_run(run_id, ap1, "approved")
    assert out["status"] == "waiting_approval" and len(fw.reissued) == 1

    await seed_approval(pool, run_id, ap2, "approved", seq=2)
    await store.put(run_id, "cap-replaced")  # the older of two reissues was stored last
    both = await asyncio.gather(
        a.state.run_service.resume_run(run_id, ap2, "approved"),
        b.state.run_service.resume_run(run_id, ap2, "approved"),
        return_exceptions=True,
    )
    won = [r for r in both if not isinstance(r, BaseException)]
    lost = [r for r in both if isinstance(r, WardenError)]
    assert len(won) == 1 and len(lost) == 1 and lost[0].code == "RUN_BUSY"
    assert won[0]["status"] == "completed"
    assert fw.refused == 1 and len(fw.reissued) == 2  # refused once, recovered once
    assert len(fw.used) == 4 and not fw.results
    assert await redis.get(key) is None


async def test_the_sweep_of_one_copy_leaves_the_runs_of_a_live_copy_alone(
    h: Harness, pool: asyncpg.Pool, redis: Any, agent: str
) -> None:
    fw = RevokingFW([allowed("v1")])
    fw.pool, fw.gate = pool, asyncio.Event()
    a, b, _ = two_copies(h, fw, redis, ttl_s=0.6)
    h.plans.append(PLAN)
    running = asyncio.create_task(a.state.run_service.create("sec", "send it", "local"))
    for _ in range(100):
        if fw.used:
            break
        await asyncio.sleep(0.05)
    (run_id,) = fw.current
    dead = await orphan(pool, agent, "running")  # its copy just died: the lease still lives
    await redis.set(f"warden:runlive:{dead}", "gone", px=600)
    async with b.router.lifespan_context(b):
        assert (await row_of(pool, dead))["s"] == "running"
        assert await wait_status(pool, dead, "failed") == "failed"  # expired, then two looks
        assert (await row_of(pool, dead))["error"] == "RUN_INTERRUPTED"
        assert (await row_of(pool, run_id))["s"] == "running"
        fw.gate.set()
        assert (await running)["status"] == "completed"
