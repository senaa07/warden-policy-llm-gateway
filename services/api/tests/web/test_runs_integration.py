# ruff: noqa: F811, F401
import asyncio
import hashlib
import json
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

import asyncpg
import httpx
import pytest
import redis.asyncio as aioredis
from langgraph.checkpoint.memory import InMemorySaver
from run_fakes import (
    MAIL,
    FakeContent,
    FakeFW,
    FakeRag,
    NoExtractor,
    allowed,
    answer,
    call,
    load_catalog,
    seed_approval,
    select_all,
)
from test_cache_integration import cache, worker

# the fixtures and helpers of the session tests are reused as they are
from test_sessions_integration import (
    ORIGIN,
    PW,
    REDIS_URL,
    Noclose,
    csrf,
    login,
    pool,
    pw_hash,
    redis,
)
from warden_api.approval_watch import fail_orphans
from warden_api.cache import Cache, OutboxWorker, main_redis
from warden_api.capability_store import CapabilityStore
from warden_api.content import ContentViewer
from warden_api.firewall_client import ToolCallResult
from warden_api.graph import Deps, LostClaim, _set_status, build_graph
from warden_api.main import create_app
from warden_api.run_leases import RunLeases
from warden_api.run_steps import Claim
from warden_api.runtime import Runtime
from warden_api.web.app import WebSettings, create_browser_app
from warden_api.web.notices import ApprovalNotices
from warden_api.web.run_events import RunEvents
from warden_common.errors import WardenError

pytestmark = pytest.mark.integration
AGENT = "agent:zz-web-test-2"
BUNDLE = "bundle:zz-web-test-2"
CANARY = "SECRET-CANARY-7731"
NEW_PW = "another long password"


@pytest.fixture
async def agent(pool: asyncpg.Pool) -> str:
    """A fixed scratch agent with an active bundle (runs reference it, so it is never deleted)."""
    await pool.execute(
        "INSERT INTO principals (id, kind, name) VALUES ($1, 'agent', $1) ON CONFLICT DO NOTHING",
        AGENT,
    )
    await pool.execute(
        "INSERT INTO policy_bundles (id, name, version, status, rego_uri, data_json, sha256,"
        " created_by) VALUES ($1, 'zz-web-test-2', '1', 'active', '', $2::jsonb, '\\x00', 'sec')"
        " ON CONFLICT DO NOTHING",
        BUNDLE,
        json.dumps({"risk_tiers": {"low": ["mail.search", "rag.search"], "high": ["mail.send"]}}),
    )
    await pool.execute(
        "INSERT INTO agents (id, owner_id, purpose, policy_bundle_id, gateway_key_alias)"
        " VALUES ($1, 'sec', 'web run tests', $2, 'zz') ON CONFLICT DO NOTHING",
        AGENT,
        BUNDLE,
    )
    return AGENT


async def make_user(pool: asyncpg.Pool, pw_hash: str, uid: str) -> str:
    await pool.execute(
        "INSERT INTO principals (id, kind, name, attributes) VALUES ($1, 'user', $1, $2::jsonb)"
        " ON CONFLICT DO NOTHING",
        uid,
        json.dumps({"roles": ["employee"]}),
    )
    await pool.execute(
        "INSERT INTO user_credentials (principal_id, password_hash) VALUES ($1, $2)"
        " ON CONFLICT (principal_id) DO UPDATE SET password_hash = $2, failed_count = 0,"
        " locked_until = NULL",
        uid,
        pw_hash,
    )
    return uid


@dataclass
class Harness:
    pool: asyncpg.Pool
    redis: Any
    app: Any
    fw: FakeFW
    web: Any
    events: RunEvents
    plans: list[dict[str, Any]]
    planners: dict[str, str]  # run id -> the planner the graph was told to use
    gate: asyncio.Event
    rebuild: Callable[..., tuple[Any, Any]]  # a second "process" on the same checkpoints
    cache: Cache
    content: FakeContent
    embed: dict[str, Any]  # "fn": the embedder the app uses (None: none)

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.web, client=("10.0.0.7", 1234)),
            base_url=ORIGIN,
            headers={"Origin": ORIGIN},
        )

    async def post(self, c: httpx.AsyncClient, query: str = "do it") -> httpx.Response:
        return await c.post("/api/v1/runs", json={"query": query}, headers=await csrf(c))

    async def idle(self) -> None:
        """Nothing waiting and nothing executing, three looks in a row (a run between the queue and
        the worker is in neither)."""
        wr = self.web.state.web_runs
        calm = 0
        for _ in range(400):
            quiet = (
                wr.admission is not None
                and await wr.admission.in_flight() == 0
                and (await wr.admission.waiting())[0] == len(wr._parked)
                and await self.pool.fetchval(
                    "SELECT count(*) FROM run_steps WHERE status IN ('ready','working')"
                )
                == 0
            )
            calm = calm + 1 if quiet else 0
            if calm >= 3:
                return
            await asyncio.sleep(0.05)
        state = (
            await wr.admission.in_flight(),
            await wr.admission.waiting(),
            sorted(wr._parked),
            (
                wr.runner._inflight,
                sorted(wr.runner._active),
                wr.runner.budget.in_use,
                [t.done() for t in wr.runner._loops],
            ),
            await self.pool.fetch(
                "SELECT run_id, seq, stage, status FROM run_steps WHERE status IN ('ready','working')"
            ),
        )
        raise AssertionError(f"worker did not go idle: {state}")

    async def kinds(self, run_id: str) -> list[str]:
        rows = await self.pool.fetch(
            "SELECT kind FROM run_events WHERE run_id = $1 ORDER BY seq", run_id
        )
        return [r["kind"] for r in rows]


async def clean_queue(pool: asyncpg.Pool, redis: Any) -> None:
    for key in await redis.keys("warden:s:*"):
        await redis.delete(key)
    await pool.execute(
        "UPDATE runs SET status = 'failed', error = 'TEST_CLEANUP', ended_at = now(),"
        " queued_query = NULL WHERE status = 'queued'"
    )
    # steps a stopped runner left live must not be picked up by the next test's runner
    await pool.execute(
        "UPDATE run_steps SET status = 'dead', ended_at = now(), lease_until = NULL"
        " WHERE status IN ('ready', 'working')"
    )


@pytest.fixture
async def h(
    pool: asyncpg.Pool,
    redis: Any,
    agent: str,
    monkeypatch: pytest.MonkeyPatch,
    cache: Cache,
    worker: OutboxWorker,
) -> AsyncIterator[Harness]:
    worker.start()  # seeds the generations and keeps the cache heartbeat alive
    monkeypatch.setenv("REDIS_URL", REDIS_URL)  # the app builds its own trace writer from it
    plans: list[dict[str, Any]] = []
    planners: dict[str, str] = {}
    gate = asyncio.Event()
    gate.set()
    fw = FakeFW([])
    fw.pool = pool
    content = FakeContent({"v1": CANARY, "v9": CANARY})

    async def plan_fn(*a: Any, **k: Any) -> dict[str, Any]:
        planners[k["run_id"]] = a[3]  # what the graph was told to plan with
        await gate.wait()
        return plans.pop(0) if len(plans) > 1 else plans[0]

    events = RunEvents(pool, Noclose(redis))
    deps = Deps(
        fw, content, NoExtractor(), pool, load_catalog, plan_fn, select_all, {MAIL.name: MAIL}
    )
    embed: dict[str, Any] = {"fn": None}
    deps.events = events
    saver = InMemorySaver()  # the checkpoints survive a "restart"

    async def skills_ok(_: Any) -> None:
        return None

    async def get_pool() -> asyncpg.Pool:
        return pool

    started: list[Any] = []

    def build(
        firewall: FakeFW,
        poll_s: float = 3600,
        start_workers: bool = True,
        leases: RunLeases | None = None,  # shared by the copies of the api in a test
        sweep_s: float | None = None,
        capabilities: CapabilityStore | None = None,
    ) -> tuple[Any, Any]:
        d = Deps(
            firewall,
            content,
            NoExtractor(),
            pool,
            load_catalog,
            plan_fn,
            select_all,
            {MAIL.name: MAIL},
        )
        d.events = events
        d.rag = FakeRag()
        if leases is not None:
            d.leases = leases
        if capabilities is not None:
            d.capabilities = capabilities
        d.notify = ApprovalNotices(Noclose(redis)).approval_requested
        a = create_app(
            pool=pool,
            firewall=firewall,
            runtime=Runtime(build_graph(d, saver), d),
            baseline_agent_id=agent,
            check_skills_fn=skills_ok,
            approval_poll_seconds=poll_s,
            sweep_s=sweep_s,
        )
        w = create_browser_app(
            get_pool,
            Noclose(redis),
            firewall,
            WebSettings(
                (ORIGIN,),
                stage_limits={"control": 8, "plan": 4, "extract": 4, "tool": 8, "model": 4},
            ),  # runs held at the planner must not block the others, as four workers did
            a.state.run_service,
            a.state.started,
            sealer=a.state.sealer,
            cache=cache,
            viewer=ContentViewer(content),
            embedder=lambda: embed["fn"],
        )
        for _, old in started:  # a restart: the old process takes no more runs from the queue
            old.state.web_runs.kill()
        if start_workers:
            w.state.web_runs.start(a.state.started)  # the lifespan does not run under ASGITransport
        started.append((a, w))
        return a, w

    await clean_queue(pool, redis)  # a clean queue: other tests leave waiting runs behind
    app, web = build(fw)
    app.state.started.set()  # the lifespan (and its sweep) does not run under ASGITransport
    yield Harness(
        pool, redis, app, fw, web, events, plans, planners, gate, build, cache, content, embed
    )
    gate.set()
    for a, w in started:
        await w.state.web_runs.close()
        await a.state.watcher.close()
    await clean_queue(pool, redis)


@asynccontextmanager
async def logged_in(
    h: Harness, pool: asyncpg.Pool, pw_hash: str, uid: str
) -> AsyncIterator[httpx.AsyncClient]:
    await make_user(pool, pw_hash, uid)
    async with h.client() as c:
        assert (await login(c, uid)).status_code == 200
        yield c


async def test_post_runs_and_events(h: Harness, pool: asyncpg.Pool, pw_hash: str) -> None:
    """The web run path: needs a session and csrf, answers 202 at once, records an append-only
    gapless event sequence, and never puts content in an event or on the pub/sub channel."""
    async with h.client() as anon:
        assert (await anon.post("/api/v1/runs", json={"query": "x"})).status_code == 401
    h.plans[:] = [{"steps": [answer({"literal": "ok"})]}]
    h.gate.clear()  # the planner waits: the run is in flight when POST answers
    async with logged_in(h, pool, pw_hash, "zz-run-a") as c:
        r = await c.post("/api/v1/runs", json={"query": "x"})
        assert r.status_code == 403 and r.json()["code"] == "CSRF_FAILED"
        r = await h.post(c)
        assert r.status_code == 202
        run_id = r.json()["run_id"]
        for _ in range(100):  # a worker claims it: queued -> running (held at the planner)
            row = await pool.fetchrow(
                "SELECT source, user_id, status::text s FROM runs WHERE id=$1", run_id
            )
            if row is not None and row["s"] != "queued":
                break
            await asyncio.sleep(0.05)
        assert row is not None
        assert (row["source"], row["user_id"], row["s"]) == ("web", "zz-run-a", "running")
        bad = await c.post(
            "/api/v1/runs", json={"query": "x", "user": "priya"}, headers=await csrf(c)
        )
        assert bad.status_code == 422 and bad.json()["code"] == "BAD_REQUEST"
        assert (await h.post(c, "x" * 2001)).status_code == 422
        h.gate.set()
        await h.idle()
        # the admin's chat_planner setting picks the planner of the next web run (local by default)
        try:
            await pool.execute(
                "UPDATE settings SET value = '\"claude\"' WHERE key = 'chat_planner'"
            )
            claude_run = (await h.post(c)).json()["run_id"]
            await h.idle()
        finally:
            await pool.execute("UPDATE settings SET value = '\"local\"' WHERE key = 'chat_planner'")

        # a run through an approval: the events in order, the answer named by a firewall value
        h.plans[:] = [
            {
                "steps": [
                    call("mail.send", {"to": {"literal": "a@b.co"}}, "m"),
                    answer({"literal": "Sent."}),
                ]
            }
        ]
        ap = f"ap_zz_{uuid.uuid4().hex[:10]}"
        h.fw.results = [
            ToolCallResult("pending_approval", approval_id=ap, kind="approver"),
            allowed("v9"),
        ]
        seq_run = (await h.post(c)).json()["run_id"]
        for _ in range(100):
            st = await pool.fetchval("SELECT status::text FROM runs WHERE id=$1", seq_run)
            if st == "waiting_approval":
                break
            await asyncio.sleep(0.05)
        await h.idle()
        await seed_approval(pool, seq_run, ap, "approved")  # the firewall's record decides
        await h.app.state.run_service.resume_run(seq_run, ap, "approved")
        await h.idle()  # the resume is a step of its own now

        # content never reaches an event or the pub/sub channel
        h.plans[:] = [
            {
                "steps": [
                    call("mail.search", {"query": {"literal": CANARY}}, "r"),
                    answer({"ref": "$r"}),
                ]
            }
        ]
        h.fw.results = [allowed("v1")]
        sub = h.redis.pubsub()
        await sub.psubscribe("warden:run:*")  # before the POST: nothing published is missed
        canary_run = (await h.post(c)).json()["run_id"]
        await h.idle()
    assert await pool.fetchval("SELECT status::text FROM runs WHERE id=$1", run_id) == "completed"
    assert (h.planners[run_id], h.planners[claude_run]) == ("local", "claude")

    rows = await pool.fetch(
        "SELECT seq, kind FROM run_events WHERE run_id=$1 ORDER BY seq", seq_run
    )
    assert [r["seq"] for r in rows] == list(range(1, 11))  # gapless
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
    working = await pool.fetch(
        "SELECT decision, tool, code, message, refs FROM run_events WHERE run_id=$1"
        " AND kind='working' ORDER BY seq",
        seq_run,
    )  # a phase and a catalog tool name: no arguments, no content
    assert [(w["decision"], w["tool"]) for w in working] == [
        ("plan", None),
        ("call", "mail.send"),
        ("call", "mail.send"),
    ]
    assert all(w["message"] is None and w["code"] is None and w["refs"] == "[]" for w in working)
    # a step tried again writes its event once
    from warden_api.web.run_events import STEP, RunEvents

    step = await pool.fetchval(
        "SELECT step FROM run_events WHERE run_id=$1 AND kind='working' ORDER BY seq LIMIT 1",
        seq_run,
    )
    token = STEP.set(step)
    try:
        assert (
            await RunEvents(pool, Noclose(h.redis)).emit(seq_run, "working", decision="plan") == 0
        )
    finally:
        STEP.reset(token)
    # the planner's own answer text was stored as a firewall value (derived from the query, so the
    # firewall labels it) and the answer event names it, never holds it
    assert (["v_query"], "Sent.", "text", "composed", seq_run) in h.fw.derived
    answer_refs = await pool.fetchval(
        "SELECT refs FROM run_events WHERE run_id=$1 AND kind='answer'", seq_run
    )
    assert [r["value_id"] for r in json.loads(answer_refs)] == [
        "v_lit3"
    ]  # the third literal this fake firewall stored
    assert "Sent." not in answer_refs

    rows = await pool.fetch("SELECT * FROM run_events WHERE run_id=$1", canary_run)
    assert len(rows) >= 5
    assert CANARY not in json.dumps([dict(r) for r in rows], default=str)
    assert any(json.loads(r["refs"]) for r in rows)
    pushed = []
    for _ in range(40):  # the subscribe confirmation also comes back as a None
        m = await sub.get_message(ignore_subscribe_messages=True, timeout=0.1)
        if m is not None:
            pushed.append(m["data"])
    await sub.aclose()
    assert pushed and CANARY.encode() not in b"".join(pushed)
    assert (
        await pool.fetchval("SELECT status::text FROM runs WHERE id=$1", canary_run) == "completed"
    )  # the canary reached the answer, not the trace

    # events are append-only; concurrent emits take gapless seqs; a run ends once
    rid = f"run_zz_{uuid.uuid4().hex[:10]}"
    await pool.execute(
        "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, mode, source)"
        " VALUES ($1, $2, 'sec', '\\x00', 'warden', 'web') ON CONFLICT DO NOTHING",
        rid,
        AGENT,
    )
    base = await pool.fetchval("SELECT count(*) FROM run_events WHERE run_id=$1", rid)
    seqs = await asyncio.gather(*(h.events.emit(rid, "plan") for _ in range(15)))
    assert sorted(seqs) == list(range(base + 1, base + 16))
    first = await h.events.emit(rid, "run_ended", decision="failed")
    assert first > 0 and await h.events.emit(rid, "run_ended") == 0
    for sql in (
        "UPDATE run_events SET code = 'x' WHERE run_id = $1",
        "DELETE FROM run_events WHERE run_id = $1",
    ):
        with pytest.raises(asyncpg.PostgresError):
            await pool.execute(sql, rid)
    with pytest.raises(asyncpg.PostgresError):
        await pool.execute("TRUNCATE run_events")


async def test_run_limit(h: Harness, pool: asyncpg.Pool, pw_hash: str) -> None:
    h.plans.append({"steps": [answer({"literal": "ok"})]})
    async with logged_in(h, pool, pw_hash, "zz-run-a") as a:
        for _ in range(10):
            assert (await h.post(a)).status_code == 202
        r = await h.post(a)
        assert r.status_code == 429 and r.json()["code"] == "RUN_LIMIT"
        async with logged_in(h, pool, pw_hash, "zz-run-b") as b:
            assert (await h.post(b)).status_code == 202
        await h.idle()


async def test_startup_sweep(h: Harness, pool: asyncpg.Pool, agent: str, pw_hash: str) -> None:
    """The sweep fails interrupted runs and leaves paused ones; runs are refused until it is done."""
    tag = uuid.uuid4().hex[:10]  # fresh rows: run_events is append-only
    ids = {"run": f"run_zz_{tag}_run", "wait": f"run_zz_{tag}_wait"}
    for rid, st in ((ids["run"], "running"), (ids["wait"], "waiting_approval")):
        await pool.execute(
            "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, mode, source, status)"
            " VALUES ($1, $2, 'sec', '\\x00', 'warden', 'web', $3::run_status)"
            " ON CONFLICT (id) DO UPDATE SET status = $3::run_status, error = NULL, ended_at = NULL",
            rid,
            agent,
            st,
        )
    ended: list[str] = []

    async def end(run_id: str) -> None:
        ended.append(run_id)

    async def paused(run_id: str) -> str | None:
        return "ap_1" if run_id == ids["wait"] else None  # its checkpoint waits at an approval

    await fail_orphans(pool, end, h.events, paused)
    rows = {
        r["id"]: (r["status"], r["error"])
        for r in await pool.fetch(
            "SELECT id, status::text, error FROM runs WHERE id = ANY($1)", list(ids.values())
        )
    }
    assert rows[ids["run"]] == ("failed", "RUN_INTERRUPTED")
    assert rows[ids["wait"]] == ("waiting_approval", None)  # paused: left open
    evs = await pool.fetch("SELECT kind, code FROM run_events WHERE run_id=$1", ids["run"])
    assert [(e["kind"], e["code"]) for e in evs] == [("run_ended", "RUN_INTERRUPTED")]
    assert await pool.fetchval("SELECT count(*) FROM run_events WHERE run_id=$1", ids["wait"]) == 0
    assert ids["run"] in ended and ids["wait"] not in ended

    # stopped between the firewall's end (stamps ended_at) and the status: the repeated first step
    # ends the run, it does not stay open
    cut, wr = f"run_zz_{tag}_cut", h.web.state.web_runs
    await pool.execute(
        "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, mode, source, status, ended_at)"
        " VALUES ($1, $2, 'sec', '\\x00', 'warden', 'web', 'running', now())",
        cut,
        agent,
    )
    assert await wr.steps.create(cut, 1, "control")
    await wr.runner.broker.publish("control", cut, 1)
    await h.idle()
    got = await pool.fetchrow("SELECT status::text AS s, error FROM runs WHERE id = $1", cut)
    assert got is not None and (got["s"], got["error"]) == ("failed", "RUN_INTERRUPTED")
    # an ended run is never opened again by a late step
    rt = await wr.service.runtime()
    with pytest.raises(LostClaim):
        await _set_status(rt.deps, cut, "waiting_approval")
    assert await pool.fetchval("SELECT status::text FROM runs WHERE id = $1", cut) == "failed"

    # a run posted before the sweep is done is refused with nothing recorded (so the sweep can
    # never fail a live run of this process); after it, runs start normally
    h.plans.append({"steps": [answer({"literal": "ok"})]})
    h.app.state.started.clear()
    before = await pool.fetchval("SELECT count(*) FROM runs WHERE user_id = 'zz-run-a'")
    async with logged_in(h, pool, pw_hash, "zz-run-a") as c:
        r = await h.post(c)
        assert r.status_code == 503 and r.json()["code"] == "STARTING"
        assert await pool.fetchval("SELECT count(*) FROM runs WHERE user_id = 'zz-run-a'") == before
        h.app.state.started.set()  # the lifespan's sweep is done
        run_id = (await h.post(c)).json()["run_id"]
        await h.idle()
    assert await pool.fetchval("SELECT status::text FROM runs WHERE id = $1", run_id) == "completed"


async def test_service_runs_have_no_events(h: Harness, pool: asyncpg.Pool, agent: str) -> None:
    rid = "run_zz_svc_events"
    await pool.execute(
        "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, mode)"
        " VALUES ($1, $2, 'sec', '\\x00', 'warden') ON CONFLICT DO NOTHING",
        rid,
        agent,
    )
    assert await h.events.emit(rid, "plan") == 0
    assert await pool.fetchval("SELECT count(*) FROM run_events WHERE run_id=$1", rid) == 0


def quiet(h: Harness, poll_s: float = 3600) -> tuple[Any, Any]:
    """A "process" whose workers are not started: runs it accepts stay queued."""
    app, web = h.rebuild(h.fw, poll_s, False)
    app.state.started.set()
    h.app, h.web = app, web
    return app, web


async def row_of(pool: asyncpg.Pool, run_id: str) -> Any:
    return await pool.fetchrow(
        "SELECT status::text s, error, ended_at, queued_query FROM runs WHERE id = $1", run_id
    )


async def run_one(wr: Any, run_id: str) -> None:
    """Admit one waiting run and run all its steps in this process (the broker is not started)."""
    if wr.admission is None:
        await wr.build()
    got = await wr.admission.claim(run_id)
    if got is None:
        return
    if got.expired:
        await wr._emit_ended(run_id, "RUN_EXPIRED")
        return
    steps = wr.runner.steps
    claim = await steps.claim(run_id, 1)
    while claim is not None:
        nxt = await wr.driver.run_step(claim, claim.stage)
        n = await steps.finish(claim, nxt)
        claim = await steps.claim(run_id, n) if n else None


async def test_waiting_line_limits_and_cancel(h: Harness, pool: asyncpg.Pool, pw_hash: str) -> None:
    """The waiting line is the queued rows: a full line and a user's limit refuse the post and
    leave no row, a cancelled run is not resurrected, and no answer shows a place in line."""
    _, web = quiet(h)
    wr = web.state.web_runs
    await wr.build()
    wr.admission.max_total, wr.admission.max_per_user = 4, 3
    async with (
        logged_in(h, pool, pw_hash, "zz-run-a") as a,
        logged_in(h, pool, pw_hash, "zz-run-b") as b,
    ):
        ids = [(await h.post(c)).json()["run_id"] for c in (a, a, a, b)]
        limit_a = await h.post(a)
        assert (limit_a.status_code, limit_a.json()["code"]) == (429, "QUEUE_USER_LIMIT")
        full = await h.post(b)
        assert (full.status_code, full.json()["code"]) == (503, "QUEUE_FULL")
        assert await pool.fetchval("SELECT count(*) FROM runs WHERE status = 'queued'") == 4
        view = (await a.get(f"/api/v1/runs/{ids[0]}")).json()
        assert view["status"] == "queued" and "queue_position" not in view
        # fair order: with a's first run in flight, b's question goes before a's second one
        assert await wr.admission.candidates() == [ids[0]]
        assert await wr.admission.claim(ids[0]) is not None
        assert (await wr.admission.candidates())[0] == ids[3]
        assert (
            await a.post(f"/api/v1/runs/{ids[1]}/cancel", headers=await csrf(a))
        ).status_code == 200
        assert ids[1] not in await wr.admission.candidates(limit=10)
        listed = {x["run_id"]: x["cancelled"] for x in (await a.get("/api/v1/runs")).json()["runs"]}
        assert listed[ids[1]] is True and listed[ids[0]] is False


async def test_claims_start_once_and_are_judged_at_start(
    h: Harness, pool: asyncpg.Pool, agent: str, pw_hash: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """12 parallel claims start a run once and wipe the question; a user disabled, an agent
    suspended or a question that cannot be opened while waiting ends the run with a code and a
    run_ended event."""
    _, web = quiet(h)
    wr = web.state.web_runs
    h.plans[:] = [{"steps": [answer({"literal": "ok"})]}]
    async with logged_in(h, pool, pw_hash, "zz-run-a") as c:
        ok, off, susp, bad, moved, held, stuck, late = [
            (await h.post(c, f"question {i}")).json()["run_id"] for i in range(8)
        ]
        assert (await row_of(pool, ok))["queued_query"] is not None  # sealed, never plain
        assert b"question" not in bytes((await row_of(pool, ok))["queued_query"])
        await asyncio.gather(*(run_one(wr, ok) for _ in range(12)))
        r = await row_of(pool, ok)
        assert (r["s"], r["queued_query"]) == ("completed", None) and h.fw.ended.count(ok) == 1

        await pool.execute("UPDATE principals SET disabled_at = now() WHERE id = 'zz-run-a'")
        try:
            await run_one(wr, off)
        finally:
            await pool.execute("UPDATE principals SET disabled_at = NULL WHERE id = 'zz-run-a'")
        await pool.execute("UPDATE agents SET suspended_at = now() WHERE id = $1", agent)
        try:
            await run_one(wr, susp)
        finally:
            await pool.execute("UPDATE agents SET suspended_at = NULL WHERE id = $1", agent)
        await pool.execute(
            "UPDATE runs SET queued_query = '\\x00' || queued_query WHERE id = $1", bad
        )
        await run_one(wr, bad)  # the sealed blob was damaged
        for rid, code in (
            (off, "USER_DISABLED"),
            (susp, "AGENT_SUSPENDED"),
            (bad, "QUESTION_UNREADABLE"),
        ):
            r = await row_of(pool, rid)
            assert (r["s"], r["error"], r["queued_query"]) == ("failed", code, None)
            assert h.fw.ended.count(rid) == 1
            assert await h.kinds(rid) == ["run_ended"]
        # a run that waited longer than the limit is never started: judged in the claim by the
        # database clock, ended RUN_EXPIRED, question wiped, run_ended emitted, no firewall run
        await pool.execute(
            "UPDATE runs SET queued_at = now() - interval '2 hours' WHERE id = $1", late
        )
        await run_one(wr, late)
        r = await row_of(pool, late)
        assert (r["s"], r["error"], r["queued_query"]) == ("failed", "RUN_EXPIRED", None)
        assert late not in h.fw.started and await h.kinds(late) == ["run_ended"]
        # the bundle changed while the run waited: it starts under the one in force now
        await pool.execute("UPDATE policy_bundles SET sha256 = '\\x07' WHERE id = $1", BUNDLE)
        try:
            await run_one(wr, moved)
            assert (
                await pool.fetchval("SELECT policy_bundle_sha FROM runs WHERE id=$1", moved)
                == b"\x07"
            )
        finally:
            await pool.execute("UPDATE policy_bundles SET sha256 = '\\x00' WHERE id = $1", BUNDLE)
        # Postgres fails while a claimed run is being ended: it is remembered and ended on the next round
        await pool.execute(
            "UPDATE runs SET queued_query = '\\x00' || queued_query WHERE id = $1", stuck
        )

        async def lost(*a: Any, **k: Any) -> dict[str, Any]:
            return {}  # like abort_run when its own UPDATE fails: it swallows the error

        with monkeypatch.context() as m:
            m.setattr("warden_api.web.worker.abort_run", lost)
            await run_one(wr, stuck)
            assert (await row_of(pool, stuck))["s"] == "running" and stuck in wr._unended
        await wr._retry_ends()
        r = await row_of(pool, stuck)
        assert (r["s"], r["error"]) == ("failed", "INTERNAL_ERROR") and not wr._unended
        # the firewall is down: nothing is claimed or failed, the run stays queued (and so do the rest)
        h.fw.up = False
        try:
            with pytest.raises(WardenError):
                await h.app.state.run_service.preflight()
        finally:
            h.fw.up = True
        assert (await row_of(pool, held))["s"] == "queued"
        await h.app.state.run_service.preflight()
        await run_one(wr, off)  # a second claim of an ended run does nothing
        assert await h.kinds(off) == ["run_ended"]


async def test_cancel_is_for_the_owner_while_queued(
    h: Harness, pool: asyncpg.Pool, pw_hash: str
) -> None:
    quiet(h)
    async with (
        logged_in(h, pool, pw_hash, "zz-run-a") as a,
        logged_in(h, pool, pw_hash, "zz-run-b") as b,
    ):
        await pool.execute(
            "UPDATE principals SET attributes = '{\"roles\": [\"employee\"]}' WHERE id = 'zz-run-b'"
        )  # roles persist between runs of this test
        rid = (await h.post(a)).json()["run_id"]
        url = f"/api/v1/runs/{rid}/cancel"
        assert (await a.post(url)).status_code == 403  # no CSRF token
        assert (
            await b.post(url, headers=await csrf(b))
        ).status_code == 404  # not theirs, not visible
        await pool.execute(
            "UPDATE principals SET attributes = '{\"roles\": [\"admin\"]}' WHERE id = 'zz-run-b'"
        )
        async with h.client() as admin:  # an admin sees it but is not the owner
            await login(admin, "zz-run-b")
            r = await admin.post(url, headers=await csrf(admin))
            assert (r.status_code, r.json()["code"]) == (403, "FORBIDDEN")
        assert (await a.get(f"/api/v1/runs/{rid}")).json()["status"] == "queued"
        r = await a.post(url, headers=await csrf(a))
        assert r.status_code == 200 and r.json()["error_code"] == "RUN_CANCELLED"
        row = await row_of(pool, rid)
        assert (row["s"], row["error"], row["queued_query"]) == ("failed", "RUN_CANCELLED", None)
        assert await h.kinds(rid) == ["run_ended"]
        again = await a.post(url, headers=await csrf(a))
        assert (again.status_code, again.json()["code"]) == (409, "NOT_QUEUED")

        # a password reset, a disabled user and the user's own password change end that user's waiting
        # runs in the same transaction (cancelled, question wiped, off the queue and the parked set)
        wr = h.web.state.web_runs
        adm = h.client()
        await login(adm, "zz-run-b")
        ah = await csrf(adm)
        waiting = [(await h.post(a)).json()["run_id"] for _ in range(2)]
        wr._parked[waiting[1]] = ("zz-run-a", "k", 1e12)  # one of them is parked behind a lead
        other = (await h.post(b)).json()["run_id"]
        users = "/api/v1/admin/users/zz-run-a"
        assert (
            await adm.post(users + "/password", json={"password": NEW_PW}, headers=ah)
        ).status_code == 204
        for rid_ in waiting:
            r = await row_of(pool, rid_)
            assert (r["s"], r["error"], r["queued_query"]) == ("failed", "RUN_CANCELLED", None)
            assert await h.kinds(rid_) == ["run_ended"]
        assert not wr._parked and (await wr.admission.waiting())[0] == 1
        assert (await row_of(pool, other))["s"] == "queued"  # nobody else's
        await make_user(pool, pw_hash, "zz-run-a")  # the old password again
        async with h.client() as a2:
            await login(a2, "zz-run-a")
            via_disable = (await h.post(a2)).json()["run_id"]
            patched = await adm.patch(users, json={"disabled": True}, headers=ah)
            assert patched.status_code == 200
            await pool.execute("UPDATE principals SET disabled_at = NULL WHERE id = 'zz-run-a'")
        async with h.client() as a3:
            await login(a3, "zz-run-a")
            own = (await h.post(a3)).json()["run_id"]
            changed = await a3.post(
                "/api/v1/password",
                json={"current_password": PW, "new_password": NEW_PW},
                headers=await csrf(a3),
            )
            assert changed.status_code == 204
        for rid_ in (via_disable, own):
            r = await row_of(pool, rid_)
            assert (r["s"], r["error"], r["queued_query"]) == ("failed", "RUN_CANCELLED", None)
            assert await h.kinds(rid_) == ["run_ended"]
        await adm.aclose()
        await make_user(pool, pw_hash, "zz-run-a")
    await pool.execute(
        "UPDATE principals SET attributes = '{\"roles\": [\"employee\"]}' WHERE id = 'zz-run-b'"
    )


async def test_main_redis_timeouts() -> None:
    """A hung main Redis ends a call with an error; the waits done on purpose still work under the
    read timeout: the worker's idle wait wakes on an enqueue, and the event stream stays open
    (quiet longer than the read timeout, no error)."""

    async def hang(_: Any, w: Any) -> None:  # accepts, never answers
        await asyncio.sleep(30)

    server = await asyncio.start_server(hang, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    stuck = main_redis(f"redis://127.0.0.1:{port}/0", read_timeout_s=0.5)
    try:
        t0 = asyncio.get_running_loop().time()
        with pytest.raises(aioredis.TimeoutError):
            await stuck.ping()
        assert asyncio.get_running_loop().time() - t0 < 3
    finally:
        await stuck.aclose()
        server.close()

    r = main_redis(REDIS_URL, read_timeout_s=1.5)
    try:
        await r.delete("warden:test:wake")
        woke = asyncio.create_task(r.blpop(["warden:test:wake"], timeout=1))
        for _ in range(2):  # idle for 2 s in all: longer than the read timeout
            await r.blpop(["warden:test:wake"], timeout=1)
        await r.rpush("warden:test:wake", "1")
        await asyncio.wait_for(woke, 3)  # the idle wait wakes and ends without an error
        ps = r.pubsub()
        await ps.subscribe("warden:test:quiet")
        t0 = asyncio.get_running_loop().time()
        while (
            asyncio.get_running_loop().time() - t0 < 2.5
        ):  # quiet for longer than the read timeout
            assert await ps.get_message(ignore_subscribe_messages=True, timeout=2.5) is None
        await r.publish("warden:test:quiet", "x")
        assert (await ps.get_message(ignore_subscribe_messages=True, timeout=1)) is not None
        await ps.aclose()
    finally:
        await r.delete("warden:test:wake")
        await r.aclose()


# --- saved answers ---------------------------------------------------------------------------
Q = "What is the refund limit?"
MANIFEST = json.dumps([{"value_id": "c1", "title": "Refunds", "uri": "wiki/refunds"}])
RAG_PLAN = {
    "steps": [
        call("rag.search", {"query": {"literal": "refund"}}, "r"),
        answer({"ref": "$r"}, {"literal": "Done."}),
    ]
}


async def grp(pool: asyncpg.Pool, gid: str, members: list[str]) -> None:
    await pool.execute(
        "INSERT INTO principals (id, kind, name) VALUES ($1, 'group', $1) ON CONFLICT DO NOTHING",
        gid,
    )
    await pool.execute("DELETE FROM group_members WHERE group_id = $1", gid)
    for m in members:
        await pool.execute(
            "INSERT INTO group_members (group_id, member_id) VALUES ($1, $2)", gid, m
        )


async def settle(pool: asyncpg.Pool) -> None:
    """The change queue is applied to the cache (outbox empty), then a moment for the INCR."""
    for _ in range(100):
        if await pool.fetchval("SELECT count(*) FROM cache_outbox") == 0:
            break
        await asyncio.sleep(0.05)
    await asyncio.sleep(0.4)


async def stopped(
    pool: asyncpg.Pool,
    user: str,
    query: str,
    error: str = "LLM_CONFIDENTIALITY_EXCEEDED",
    restricted_from: str | None = None,
) -> str:
    """A web run that ended failed with `error`, its query value as the firewall keeps it."""
    rid, vid = f"run_{uuid.uuid4().hex[:16]}", f"v_{uuid.uuid4().hex[:12]}"
    await pool.execute(
        "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, source, status, error, ended_at,"
        " restricted_from) SELECT $1, (SELECT id FROM agents LIMIT 1), $2, '\\x00', 'web',"
        " 'failed', $3, now(), $4",
        rid,
        user,
        error,
        restricted_from,
    )
    await pool.execute(
        'INSERT INTO "values" (id, run_id, producer_kind, integrity, confidentiality, readers,'
        " value_type, inline_content, content_sha256, content_len, expires_at) VALUES ($1, $2,"
        " 'user_query', 'trusted', 'internal', '{}', 'text', '\\x00', $3, 1,"
        " now() + interval '1 day')",
        vid,
        rid,
        hashlib.sha256(query.encode()).digest(),
    )
    await pool.execute("UPDATE runs SET query_value_id = $2 WHERE id = $1", rid, vid)
    return rid


async def ask(
    h: Harness,
    c: httpx.AsyncClient,
    query: str = Q,
    fresh: bool = False,
    restricted_from: str | None = None,
) -> str:
    await settle(
        h.pool
    )  # a change made just before must not land between the run's snapshot and save
    body: dict[str, Any] = {"query": query, "fresh": fresh}
    if restricted_from:
        body["restricted_from"] = restricted_from
    r = await c.post("/api/v1/runs", json=body, headers=await csrf(c))
    assert r.status_code == 202, r.text
    await h.idle()
    return str(r.json()["run_id"])


async def row(pool: asyncpg.Pool, run_id: str) -> Any:
    return await pool.fetchrow(
        "SELECT status::text s, error, cached_from FROM runs WHERE id = $1", run_id
    )


async def test_saved_answers(
    h: Harness, pool: asyncpg.Pool, pw_hash: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same group scope shares, authorised on every hit by the firewall's live readers; an asker-only
    answer, a my-access answer, a change during the run, a removed member and `fresh` never serve."""
    users = ["zz-sa", "zz-sb", "zz-sc", "zz-sd"]
    for u in users:
        await make_user(pool, pw_hash, u)
    await grp(pool, "group:zz-g1", ["zz-sa", "zz-sb", "zz-sc"])
    await grp(pool, "group:zz-g2", ["zz-sd"])
    h.content.default = "text"
    h.content.data["v1"] = MANIFEST
    await h.fw.seed_audit("rag.search")
    await settle(pool)
    h.fw.audited = {"rag.search"}
    h.fw.readers = {"v1": ("zz-sa", "zz-sb")}  # user ids only, as the firewall expands groups
    h.plans[:] = [RAG_PLAN]
    h.fw.results = [ToolCallResult("allowed", tool_call_id="tc")] * 30
    try:
        async with (
            logged_in(h, pool, pw_hash, "zz-sa") as a,
            logged_in(h, pool, pw_hash, "zz-sb") as b,
            logged_in(h, pool, pw_hash, "zz-sc") as c,
            logged_in(h, pool, pw_hash, "zz-sd") as d,
        ):
            origin = await ask(h, a)
            assert (await row(pool, origin))["s"] == "completed"
            planned = len(h.planners)
            # a listed user of the same groups is served: no planner, recorded, traced as a run
            hit = await ask(h, b, "  What is   the refund limit? ")
            assert len(h.planners) == planned and hit not in h.planners
            r = await row(pool, hit)
            assert (r["s"], r["cached_from"]) == ("completed", origin)
            assert await pool.fetchval("SELECT queued_query FROM runs WHERE id=$1", hit) is None
            assert hit in h.fw.started and hit in h.fw.ended
            wr = h.web.state.web_runs
            assert hit not in (await h.app.state.run_service.runtime()).deps.answers
            assert hit not in wr._nopark
            # a stop after the saved answer's event and before the run's end: the repeated first step
            # ends the run and never answers a second time
            await pool.execute(
                "UPDATE runs SET status = 'running', ended_at = NULL WHERE id = $1", hit
            )
            before = await pool.fetchval(
                "SELECT count(*) FROM run_events WHERE run_id = $1 AND kind = 'answer'", hit
            )
            assert (
                await h.web.state.web_runs.begin(Claim(hit, 99, "control", uuid.uuid4(), 2)) is None
            )
            assert (await row(pool, hit))["s"] == "completed"
            assert (
                before == 1
                and await pool.fetchval(
                    "SELECT count(*) FROM run_events WHERE run_id = $1 AND kind = 'answer'", hit
                )
                == 1
            )
            kinds = await h.kinds(hit)
            assert kinds == ["answer", "run_ended"]
            body = (await b.get(f"/api/v1/runs/{hit}")).json()
            assert body["cached"] is True and body["cached_at"] is not None
            parts = [p["value_id"] for p in body["answer_parts"]]
            assert parts[0] == "v1" and len(parts) == 2
            for vid in parts:  # the original ref and the literal derived again: both reveal
                shown = await b.get(f"/api/v1/runs/{hit}/values/{vid}")
                assert shown.json()["state"] == "shown"
            listed = (await b.get("/api/v1/runs")).json()["runs"]
            assert {x["run_id"]: x["cached"] for x in listed}[hit] is True
            for text in (json.dumps(body), json.dumps(listed)):
                assert origin not in text and "cached_from" not in text
            # same groups but NOT among the readers: a miss and a normal run, nothing of the entry
            miss = await ask(h, c)
            assert miss in h.planners and (await row(pool, miss))["cached_from"] is None
            # another group scope never finds it
            other = await ask(h, d)
            assert other in h.planners and (await row(pool, other))["cached_from"] is None
            # a run the user confirmed after LLM_CONFIDENTIALITY_EXCEEDED never uses, joins or writes
            # a saved answer; another user, another error, another question, a confirmed run and a
            # missing run are one and the same refusal
            await h.redis.delete("warden:runs:zz-sa", "warden:runs:zz-sb")
            stop = await stopped(pool, "zz-sa", Q)
            wrong = await stopped(pool, "zz-sa", Q, "PLAN_INVALID")
            again = await stopped(pool, "zz-sa", Q, restricted_from=stop)
            assert (await a.get(f"/api/v1/runs/{stop}")).json()["can_confirm_restricted"] is True
            assert (await b.get(f"/api/v1/runs/{stop}")).status_code == 404
            for who, old, text in (
                (b, stop, Q), (a, wrong, Q), (a, stop, "another question"), (a, again, Q),
                (a, "run_0123456789abcdef", Q),
            ):  # fmt: skip
                r = await who.post(
                    "/api/v1/runs",
                    json={"query": text, "restricted_from": old},
                    headers=await csrf(who),
                )
                assert (r.status_code, r.json()["code"]) == (409, "RESTRICTED_REFUSED"), r.text
            r = await a.post(  # unknown fields stay refused, an id of another form is a 422
                "/api/v1/runs", json={"query": Q, "restricted_from": "x"}, headers=await csrf(a)
            )
            assert r.status_code == 422
            await h.redis.delete("warden:runs:zz-sa", "warden:runs:zz-sb")  # refusals count too
            planned = len(h.planners)
            conf = await ask(h, a, Q, restricted_from=stop)
            assert await pool.fetchval("SELECT restricted_from FROM runs WHERE id=$1", conf) == stop
            r = await row(pool, conf)
            assert (r["s"], r["cached_from"]) == ("completed", None)
            assert (
                conf in h.planners and len(h.planners) == planned + 1
            )  # the saved answer is not used
            stop2 = await stopped(pool, "zz-sa", "restricted only")
            await ask(h, a, "restricted only", restricted_from=stop2)
            assert (await ask(h, b, "restricted only")) in h.planners  # and nothing was written
            assert (await a.get(f"/api/v1/runs/{conf}")).json()["can_confirm_restricted"] is False
            # upper and lower case stay distinct in the key
            assert (await ask(h, b, "what is the refund limit?")) in h.planners
            # a value whose content expired is a miss; a hit that fails after its start continues
            # the same run as a normal run (started once, nothing of the saved answer shown)
            await ask(h, a, "expiry")
            h.content.expired.add("v1")
            exp = await ask(h, b, "expiry")
            assert exp in h.planners and (await row(pool, exp))["cached_from"] is None
            h.content.expired.clear()
            await ask(h, a, "derive fails")
            h.fw.derive_fails = 1
            fell = await ask(h, b, "derive fails")
            assert fell in h.planners and h.fw.started.count(fell) == 1
            rf = await row(pool, fell)
            assert (rf["s"], rf["cached_from"]) == ("completed", None)
            assert (await h.kinds(fell))[:2] == ["working", "plan"] and "answer" in await h.kinds(
                fell
            )
            # a search that found nothing is never saved
            h.content.data["v1"] = "[]"
            await ask(h, a, "nothing found")
            assert (await ask(h, b, "nothing found")) in h.planners
            h.content.data["v1"] = MANIFEST
            # fresh skips the lookup
            fresh = await ask(h, b, fresh=True)
            assert fresh in h.planners and (await row(pool, fresh))["cached_from"] is None
            # asker-only and my-access answers are never saved
            h.fw.readers["v1"] = ("zz-sa",)
            solo = await ask(h, a, "solo question")
            assert (await row(pool, solo))["s"] == "completed"
            assert (await row(pool, await ask(h, b, "solo question")))["cached_from"] is None
            mine = await ask(h, a, "what groups am i in")
            assert (await row(pool, await ask(h, a, "what groups am i in")))["cached_from"] is None
            assert mine not in h.planners
            h.fw.readers["v1"] = ("zz-sa", "zz-sb")
            # a change after the run read its data (while it waits at the planner): not saved
            await settle(pool)
            h.gate.clear()
            r = await a.post("/api/v1/runs", json={"query": "late change"}, headers=await csrf(a))
            late = r.json()["run_id"]
            for _ in range(100):  # the snapshot precedes the planner: wait for the planner itself
                if late in h.planners:
                    break
                await asyncio.sleep(0.05)
            assert late in h.planners
            await h.cache.bump("documents")
            h.gate.set()
            await h.idle()
            assert (await row(pool, await ask(h, b, "late change")))["cached_from"] is None
            # a hit that times out inside the firewall's start goes on as a normal run and is never
            # shown as a saved answer; one that times out while its answer event is written is not
            # run again (a second answer event)
            await h.redis.delete("warden:runs:zz-sa", "warden:runs:zz-sb")  # the run window
            await ask(h, a, "slow start")
            await ask(h, a, "slow emit")
            real_start, real_emit = h.fw.start_run, h.events.emit
            slow = [1]

            async def slow_start(*a: Any, **k: Any) -> Any:
                if slow:
                    slow.pop()
                    await asyncio.sleep(2)
                return await real_start(*a, **k)

            async def slow_emit(run_id: str, kind: str, **k: Any) -> Any:
                out = await real_emit(run_id, kind, **k)
                if kind == "answer" and slow:
                    slow.pop()
                    await asyncio.sleep(2)  # a publish that hangs after the event is stored
                return out

            with monkeypatch.context() as m:
                m.setattr("warden_api.web.worker.HIT_TIMEOUT_S", 0.5)
                m.setattr(h.fw, "start_run", slow_start)
                t1 = await ask(h, b, "slow start")
                m.setattr(h.fw, "start_run", real_start)
                m.setattr(h.events, "emit", slow_emit)
                slow.append(1)
                t2 = await ask(h, b, "slow emit")
            r1, r2 = await row(pool, t1), await row(pool, t2)
            assert (r1["s"], r1["cached_from"]) == ("completed", None) and t1 in h.planners
            assert (r2["s"], r2["cached_from"] is not None) == ("completed", True)
            assert t2 not in h.planners and (await h.kinds(t2)).count("answer") == 1
            # a rule-based group is part of the scope: leaving ONE required group ends the hit at once
            for u in ("zz-se", "zz-sf"):
                await make_user(pool, pw_hash, u)
            await grp(pool, "group:zz-g3", ["zz-se", "zz-sf"])
            await grp(pool, "group:zz-g4", ["zz-se", "zz-sf"])
            await pool.execute(
                "INSERT INTO principals (id, kind, name) VALUES ('group:zz-g5', 'group', 'g5')"
            )
            await pool.execute(
                "INSERT INTO group_rules VALUES ('group:zz-g5', '{group:zz-g3,group:zz-g4}')"
            )
            h.fw.readers["v1"] = ("zz-se", "zz-sf")
            await settle(pool)
            async with (
                logged_in(h, pool, pw_hash, "zz-se") as e,
                logged_in(h, pool, pw_hash, "zz-sf") as f,
            ):
                assert (await row(pool, await ask(h, e, "rule q")))["s"] == "completed"
                assert (await row(pool, await ask(h, f, "rule q")))["cached_from"] is not None
                await pool.execute(
                    "DELETE FROM group_members WHERE group_id = 'group:zz-g4' AND member_id = 'zz-sf'"
                )
                await settle(pool)
                gone_rule = await ask(h, f, "rule q")
                assert gone_rule in h.planners
                assert (await row(pool, gone_rule))["cached_from"] is None
            h.fw.readers["v1"] = ("zz-sa", "zz-sb")
            # a user removed from the group after the save gets no hit
            assert (await row(pool, await ask(h, a, "removal")))["s"] == "completed"
            assert (await row(pool, await ask(h, b, "removal")))["cached_from"] is not None
            await grp(pool, "group:zz-g1", ["zz-sa", "zz-sc"])
            await settle(pool)
            gone = await ask(h, b, "removal")
            assert gone in h.planners and (await row(pool, gone))["cached_from"] is None
    finally:
        await pool.execute("DELETE FROM group_rules WHERE group_id LIKE 'group:zz-g%'")
        await pool.execute("DELETE FROM group_members WHERE group_id LIKE 'group:zz-g%'")
        await pool.execute("DELETE FROM principals WHERE id LIKE 'group:zz-g%'")


async def test_reworded_saved_answers(h: Harness, pool: asyncpg.Pool, pw_hash: str) -> None:
    """A reworded question of the same groups is served from the saved answer when the fixed rules
    and the cosine agree and the usual checks pass; a different question with cosine 1.0, a far one,
    another group, a changed document set, a failing embedder and `fresh` run normally. Nothing
    readable in Redis."""
    for u in ("zz-ra", "zz-rb", "zz-rc"):
        await make_user(pool, pw_hash, u)
    await grp(pool, "group:zz-g1", ["zz-ra", "zz-rb"])
    await grp(pool, "group:zz-g2", ["zz-rc"])
    h.content.default = "text"
    h.content.data["v1"] = MANIFEST
    await h.fw.seed_audit("rag.search")
    await settle(pool)
    h.fw.audited = {"rag.search"}
    h.fw.readers = {"v1": ("zz-ra", "zz-rb", "zz-rc")}
    h.plans[:] = [RAG_PLAN]
    h.fw.results = [ToolCallResult("allowed", tool_call_id="tc")] * 40
    vecs = {
        "What is the refund limit?": [1.0, 0.0],
        "Tell me the refund limit": [0.9, 0.3],
        "What is the refund limit for managers?": [1.0, 0.0],  # cosine 1.0, another question
        "refund limit": [0.0, 1.0],  # same words, but too far for the cut-off
    }

    async def embed(texts: list[str]) -> list[list[float]]:
        return [vecs[t] for t in texts]

    async def boom(texts: list[str]) -> list[list[float]]:
        raise RuntimeError("embedder down")

    h.embed["fn"] = embed
    try:
        async with (
            logged_in(h, pool, pw_hash, "zz-ra") as a,
            logged_in(h, pool, pw_hash, "zz-rb") as b,
            logged_in(h, pool, pw_hash, "zz-rc") as c,
        ):
            origin = await ask(h, a, Q)
            assert (await row(pool, origin))["s"] == "completed"
            planned = len(h.planners)
            hit = await ask(h, b, "Tell me the refund limit")
            r = await row(pool, hit)
            assert (r["s"], r["cached_from"]) == ("completed", origin)
            assert len(h.planners) == planned and h.cache.answer_similar == 1
            assert (await h.cache.stats())["answers_saved"] == 1  # only `ans:` keys
            for q in ("refund limit", "What is the refund limit for managers?"):
                run = await ask(h, b, q)
                assert run in h.planners and (await row(pool, run))["cached_from"] is None
            assert h.cache.answer_similar == 1
            other = await ask(h, c, "Tell me the refund limit")  # another group scope
            assert other in h.planners and (await row(pool, other))["cached_from"] is None
            fresh = await ask(h, b, "Tell me the refund limit", fresh=True)
            assert fresh in h.planners
            await h.cache.bump("documents")  # saved answers of the old documents are gone
            await settle(pool)
            changed = await ask(h, b, "Tell me the refund limit")
            assert changed in h.planners and (await row(pool, changed))["cached_from"] is None
            h.embed["fn"] = boom  # the exact match needs no embedder; a reworded one runs normally
            exact = await ask(h, b, "Tell me the refund limit")
            assert (await row(pool, exact))["cached_from"] is not None
            assert h.cache.answer_similar == 1
            down = await ask(h, a, Q)
            assert down in h.planners and (await row(pool, down))["cached_from"] is None
            rd = h.cache._r
            for k in await rd.keys("*"):
                got = (
                    [await rd.get(k)]
                    if await rd.type(k) == b"string"
                    else await rd.lrange(k, 0, -1)
                )
                for text in [k, *got]:
                    assert b"refund" not in bytes(text or b"").lower()
    finally:
        await pool.execute("DELETE FROM group_members WHERE group_id LIKE 'group:zz-g%'")
        await pool.execute("DELETE FROM principals WHERE id LIKE 'group:zz-g%'")


async def test_same_question_shares_one_run(
    h: Harness, pool: asyncpg.Pool, pw_hash: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same question at the same time: one leader, the other run parks (queued, no worker, counted
    in the limit, cancellable, no queue position) and is then served; a leader that ends without a
    saved answer (a tool other than rag.search) releases the parked run at once, which runs normally."""
    for u in ("zz-pa", "zz-pb", "zz-pc"):
        await make_user(pool, pw_hash, u)
    await grp(pool, "group:zz-g1", ["zz-pa", "zz-pb", "zz-pc"])
    h.content.default = "text"
    h.content.data["v1"] = MANIFEST
    await h.fw.seed_audit("rag.search", "mail.send")
    await settle(pool)
    h.fw.audited = {"rag.search"}
    h.fw.readers = {"v1": ("zz-pa", "zz-pb", "zz-pc")}
    wr = h.web.state.web_runs
    rag_ok = ToolCallResult("allowed", tool_call_id="tc")
    try:
        async with (
            logged_in(h, pool, pw_hash, "zz-pa") as a,
            logged_in(h, pool, pw_hash, "zz-pb") as b,
            logged_in(h, pool, pw_hash, "zz-pc") as c,
        ):
            h.plans[:] = [RAG_PLAN]
            h.fw.results = [rag_ok] * 5
            await settle(pool)
            h.gate.clear()  # the leader waits at the planner
            lead = (await a.post("/api/v1/runs", json={"query": Q}, headers=await csrf(a))).json()
            for _ in range(100):
                if await wr.admission.in_flight() == 1:
                    break
                await asyncio.sleep(0.05)
            parked = (await b.post("/api/v1/runs", json={"query": Q}, headers=await csrf(b))).json()
            gone = (await c.post("/api/v1/runs", json={"query": Q}, headers=await csrf(c))).json()
            for _ in range(100):
                if len(wr._parked) == 2:
                    break
                await asyncio.sleep(0.05)
            assert set(wr._parked) == {parked["run_id"], gone["run_id"]}
            assert await wr.admission.in_flight() == 1  # parked runs hold no worker
            assert (await row(pool, parked["run_id"]))["s"] == "queued"
            body = (await b.get(f"/api/v1/runs/{parked['run_id']}")).json()
            assert body["status"] == "queued" and "queue_position" not in body
            # a parked run can be cancelled and is never started later
            assert (
                await c.post(f"/api/v1/runs/{gone['run_id']}/cancel", headers=await csrf(c))
            ).status_code == 200
            # a parked run follows the waiting limit too: past it, it leaves parking and ends RUN_EXPIRED
            aged = (await a.post("/api/v1/runs", json={"query": Q}, headers=await csrf(a))).json()
            for _ in range(100):
                if aged["run_id"] in wr._parked:
                    break
                await asyncio.sleep(0.05)
            assert aged["run_id"] in wr._parked
            await pool.execute(
                "UPDATE runs SET queued_at = now() - interval '2 hours' WHERE id = $1",
                aged["run_id"],
            )
            for _ in range(100):
                if (await row(pool, aged["run_id"]))["s"] == "failed":
                    break
                await asyncio.sleep(0.05)
            assert (await row(pool, aged["run_id"]))["error"] == "RUN_EXPIRED"
            assert aged["run_id"] not in wr._parked and aged["run_id"] not in h.planners
            assert await h.kinds(aged["run_id"]) == ["run_ended"]
            h.gate.set()
            await h.idle()
            for _ in range(100):
                if (await row(pool, parked["run_id"]))["s"] == "completed":
                    break
                await asyncio.sleep(0.05)
            served = await row(pool, parked["run_id"])
            assert (served["s"], served["cached_from"]) == ("completed", lead["run_id"])
            assert parked["run_id"] not in h.planners
            assert (await row(pool, gone["run_id"]))["error"] == "RUN_CANCELLED"

            # a leader that ends without a saved answer releases the parked run at once
            q2 = "a different question"
            h.plans[:] = [
                {
                    "steps": [
                        call("mail.send", {"to": {"literal": "a@b.co"}}, "m"),
                        answer({"literal": "x"}),
                    ]
                },
                {"steps": [answer({"literal": "plain"})]},
            ]
            h.fw.results = [ToolCallResult("pending_approval", approval_id="ap_p", kind="approver")]
            await settle(pool)
            h.gate.clear()
            lead2 = (await a.post("/api/v1/runs", json={"query": q2}, headers=await csrf(a))).json()
            for _ in range(100):
                if await wr.admission.in_flight() == 1:
                    break
                await asyncio.sleep(0.05)
            second = (
                await b.post("/api/v1/runs", json={"query": q2}, headers=await csrf(b))
            ).json()
            for _ in range(100):
                if second["run_id"] in wr._parked:
                    break
                await asyncio.sleep(0.05)
            assert second["run_id"] in wr._parked
            h.gate.set()  # the leader's plan names mail.send: the lead is released, then it pauses
            for _ in range(200):
                if (await row(pool, second["run_id"]))["s"] == "completed":
                    break
                await asyncio.sleep(0.05)
            r2 = await row(pool, second["run_id"])
            assert (r2["s"], r2["cached_from"]) == ("completed", None)
            assert (await row(pool, lead2["run_id"]))["s"] == "waiting_approval"
            assert not wr._parked

            # a lead left by a dead process (its run is no longer running) parks nobody
            q3 = "a third question"
            h.plans[:] = [{"steps": [answer({"literal": "x"})]}]
            await settle(pool)
            h.gate.clear()
            dead = (await a.post("/api/v1/runs", json={"query": q3}, headers=await csrf(a))).json()
            for _ in range(100):
                if dead["run_id"] in h.planners:
                    break
                await asyncio.sleep(0.05)
            await pool.execute(  # what the restart sweep does to a run of the dead process
                "UPDATE runs SET status = 'failed', error = 'RUN_INTERRUPTED', ended_at = now()"
                " WHERE id = $1",
                dead["run_id"],
            )
            third = (await b.post("/api/v1/runs", json={"query": q3}, headers=await csrf(b))).json()
            for _ in range(100):
                if third["run_id"] in h.planners:
                    break
                await asyncio.sleep(0.05)
            assert third["run_id"] in h.planners and third["run_id"] not in wr._parked
            h.gate.set()
            await h.idle()

            # the same question at the same instant, free workers: it runs once (the first to decide
            # holds the key), the other is a saved answer; other groups run normally; no slot is left
            await make_user(pool, pw_hash, "zz-pd")  # in no group: another scope
            q4 = "asked at the same instant"
            h.plans[:] = [RAG_PLAN]
            h.fw.results = [rag_ok] * 5
            await settle(pool)
            h.gate.clear()
            async with logged_in(h, pool, pw_hash, "zz-pd") as d:
                hdrs = [await csrf(x) for x in (a, b, d)]
                both = await asyncio.gather(
                    *(
                        x.post("/api/v1/runs", json={"query": q4}, headers=hd)
                        for x, hd in zip((a, b, d), hdrs, strict=True)
                    )
                )
                ids = [r.json()["run_id"] for r in both]
                for _ in range(100):
                    if ids[2] in h.planners and any(i in h.planners for i in ids[:2]):
                        break
                    await asyncio.sleep(0.05)
                await asyncio.sleep(0.5)  # the second run would have reached the planner by now
                assert sum(i in h.planners for i in ids[:2]) == 1 and ids[2] in h.planners
                h.gate.set()
                await h.idle()
                for _ in range(100):
                    states = [(await row(pool, i))["s"] for i in ids]
                    if states == ["completed"] * 3:
                        break
                    await asyncio.sleep(0.05)
                first, second = sorted(ids[:2], key=lambda i: i not in h.planners)
                assert (await row(pool, second))[
                    "cached_from"
                ] == first and second not in h.planners
                assert (await row(pool, ids[2]))["cached_from"] is None
                assert not wr._deciding and not wr._parked

                # a leader cancelled while it decides gives the slot back; the parked run then runs
                q5 = "leader cancelled while deciding"
                h.plans[:] = [{"steps": [answer({"literal": "plain"})]}]
                with monkeypatch.context() as m:
                    real_get = wr.answers.get
                    hung: list[int] = []

                    async def stuck(*a_: Any, **k: Any) -> Any:
                        if not hung:  # only the first lookup (the leader's) hangs
                            hung.append(1)
                            await asyncio.sleep(60)
                        return await real_get(*a_, **k)

                    m.setattr(wr.answers, "get", stuck)
                    lead5 = (
                        await a.post("/api/v1/runs", json={"query": q5}, headers=await csrf(a))
                    ).json()
                    for _ in range(100):
                        if wr._deciding:
                            break
                        await asyncio.sleep(0.05)
                    assert list(wr._deciding.values()) == [lead5["run_id"]]
                    follower = (
                        await b.post("/api/v1/runs", json={"query": q5}, headers=await csrf(b))
                    ).json()
                    for _ in range(100):
                        if follower["run_id"] in wr._parked:
                            break
                        await asyncio.sleep(0.05)
                    assert follower["run_id"] in wr._parked
                    for t in list(wr.runner._tasks):
                        t.cancel()
                    for _ in range(100):
                        if not wr._deciding:
                            break
                        await asyncio.sleep(0.05)
                    assert not wr._deciding
                for _ in range(200):
                    if (await row(pool, follower["run_id"]))["s"] == "completed":
                        break
                    await asyncio.sleep(0.05)
                assert (await row(pool, follower["run_id"]))["s"] == "completed"
                assert not wr._deciding and not wr._parked
    finally:
        await pool.execute("DELETE FROM group_members WHERE group_id LIKE 'group:zz-g%'")
        await pool.execute("DELETE FROM principals WHERE id LIKE 'group:zz-g%'")


async def test_undecided_approval_at_a_repeated_step_stays_paused(h: Harness, pw_hash: str) -> None:
    """The process stopped after the approval checkpoint and before the step finished: the step is
    claimed again, finds the approval undecided and ends without error; the watcher stays armed and
    the later decision still resumes the run."""
    pool, wr = h.pool, h.web.state.web_runs
    h.plans[:] = [
        {
            "steps": [
                call("mail.send", {"to": {"literal": "a@b.co"}}, "m"),
                answer({"literal": "ok"}),
            ]
        }
    ]
    ap = f"ap_zz_{uuid.uuid4().hex[:10]}"
    h.fw.results = [
        ToolCallResult("pending_approval", approval_id=ap, kind="approver"),
        allowed("v9"),
    ]
    async with logged_in(h, pool, pw_hash, "zz-run-u") as c:
        run_id = (await h.post(c)).json()["run_id"]
        for _ in range(100):
            if await pool.fetchval("SELECT status::text FROM runs WHERE id=$1", run_id) == (
                "waiting_approval"
            ):
                break
            await asyncio.sleep(0.05)
        await h.idle()
        seq = await pool.fetchval("SELECT max(seq) FROM run_steps WHERE run_id=$1", run_id)
        assert await wr.steps.create(run_id, seq + 1, "control")  # the repeated step
        await wr.runner.broker.publish("control", run_id, seq + 1)
        await h.idle()
        row = await pool.fetchrow("SELECT status::text AS s, error FROM runs WHERE id=$1", run_id)
        assert row is not None and (row["s"], row["error"]) == ("waiting_approval", None)
        assert not await pool.fetchval(
            "SELECT count(*) FROM run_steps WHERE run_id=$1 AND status='dead'", run_id
        )
        assert h.app.state.watcher.active() == 1  # armed: the decision will resume it
        await seed_approval(pool, run_id, ap, "approved")
        await h.app.state.run_service.resume_run(run_id, ap, "approved")
        await h.idle()
        assert await pool.fetchval("SELECT status::text FROM runs WHERE id=$1", run_id) == (
            "completed"
        )
