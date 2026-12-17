# ruff: noqa: F811, F401
import asyncio
import json
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

import asyncpg
import httpx
import pytest
from langgraph.checkpoint.memory import InMemorySaver
from run_fakes import (
    MAIL,
    FakeContent,
    FakeFW,
    NoExtractor,
    allowed,
    answer,
    call,
    load_catalog,
    select_all,
)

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
from warden_api.firewall_client import ToolCallResult
from warden_api.graph import Deps, build_graph
from warden_api.main import create_app
from warden_api.runtime import Runtime
from warden_api.web.app import WebSettings, create_browser_app
from warden_api.web.notices import ApprovalNotices
from warden_api.web.run_events import RunEvents

pytestmark = pytest.mark.integration
AGENT = "agent:zz-web-test"
BUNDLE = "bundle:zz-web-test"
CANARY = "SECRET-CANARY-7731"


@pytest.fixture
async def agent(pool: asyncpg.Pool) -> str:
    """A fixed scratch agent with an active bundle (runs reference it, so it is never deleted)."""
    await pool.execute(
        "INSERT INTO principals (id, kind, name) VALUES ($1, 'agent', $1) ON CONFLICT DO NOTHING",
        AGENT,
    )
    await pool.execute(
        "INSERT INTO policy_bundles (id, name, version, status, rego_uri, data_json, sha256,"
        " created_by) VALUES ($1, 'zz-web-test', '1', 'active', '', $2::jsonb, '\\x00', 'sec')"
        " ON CONFLICT DO NOTHING",
        BUNDLE,
        json.dumps({"risk_tiers": {"low": ["mail.search"], "high": ["mail.send"]}}),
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

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.web, client=("10.0.0.7", 1234)),
            base_url=ORIGIN,
            headers={"Origin": ORIGIN},
        )

    async def post(self, c: httpx.AsyncClient, query: str = "do it") -> httpx.Response:
        return await c.post("/api/v1/runs", json={"query": query}, headers=await csrf(c))

    async def idle(self) -> None:
        for _ in range(200):
            if self.web.state.web_runs.worker.active() == 0:
                return
            await asyncio.sleep(0.05)
        raise AssertionError("worker did not go idle")

    async def kinds(self, run_id: str) -> list[str]:
        rows = await self.pool.fetch(
            "SELECT kind FROM run_events WHERE run_id = $1 ORDER BY seq", run_id
        )
        return [r["kind"] for r in rows]


@pytest.fixture
async def h(
    pool: asyncpg.Pool, redis: Any, agent: str, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[Harness]:
    monkeypatch.setenv("REDIS_URL", REDIS_URL)  # the app builds its own trace writer from it
    plans: list[dict[str, Any]] = []
    planners: dict[str, str] = {}
    gate = asyncio.Event()
    gate.set()
    fw = FakeFW([])
    content = FakeContent({"v1": CANARY, "v9": CANARY})

    async def plan_fn(*a: Any, **k: Any) -> dict[str, Any]:
        planners[k["run_id"]] = a[3]  # what the graph was told to plan with
        await gate.wait()
        return plans.pop(0) if len(plans) > 1 else plans[0]

    events = RunEvents(pool, Noclose(redis))
    deps = Deps(
        fw, content, NoExtractor(), pool, load_catalog, plan_fn, select_all, {MAIL.name: MAIL}
    )
    deps.events = events
    saver = InMemorySaver()  # the checkpoints survive a "restart"

    async def skills_ok(_: Any) -> None:
        return None

    async def get_pool() -> asyncpg.Pool:
        return pool

    started: list[Any] = []

    def build(firewall: FakeFW, poll_s: float = 3600) -> tuple[Any, Any]:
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
        d.notify = ApprovalNotices(Noclose(redis)).approval_requested
        a = create_app(
            pool=pool,
            firewall=firewall,
            runtime=Runtime(build_graph(d, saver), d),
            baseline_agent_id=agent,
            check_skills_fn=skills_ok,
            approval_poll_seconds=poll_s,
        )
        w = create_browser_app(
            get_pool,
            Noclose(redis),
            firewall,
            WebSettings(ORIGIN),
            a.state.run_service,
            a.state.started,
        )
        started.append((a, w))
        return a, w

    app, web = build(fw)
    app.state.started.set()  # the lifespan (and its sweep) does not run under ASGITransport
    yield Harness(pool, redis, app, fw, web, events, plans, planners, gate, build)
    gate.set()
    for a, w in started:
        await w.state.web_runs.worker.close()
        await a.state.watcher.close()


@asynccontextmanager
async def logged_in(
    h: Harness, pool: asyncpg.Pool, pw_hash: str, uid: str
) -> AsyncIterator[httpx.AsyncClient]:
    await make_user(pool, pw_hash, uid)
    async with h.client() as c:
        assert (await login(c, uid)).status_code == 200
        yield c


async def test_post_returns_immediately(h: Harness, pool: asyncpg.Pool, pw_hash: str) -> None:
    h.plans.append({"steps": [answer({"literal": "ok"})]})
    h.gate.clear()  # the planner waits: the run is in flight when POST answers
    async with logged_in(h, pool, pw_hash, "zz-run-a") as c:
        r = await h.post(c)
        assert r.status_code == 202
        run_id = r.json()["run_id"]
        row = await pool.fetchrow(
            "SELECT source, user_id, status::text s FROM runs WHERE id=$1", run_id
        )
        assert row is not None
        assert (row["source"], row["user_id"], row["s"]) == ("web", "zz-run-a", "running")
        bad = await c.post(
            "/api/v1/runs", json={"query": "x", "user": "priya"}, headers=await csrf(c)
        )
        assert bad.status_code == 422 and bad.json()["code"] == "BAD_REQUEST"
        long = await h.post(c, "x" * 2001)
        assert long.status_code == 422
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
    assert await pool.fetchval("SELECT status::text FROM runs WHERE id=$1", run_id) == "completed"
    assert (h.planners[run_id], h.planners[claude_run]) == ("local", "claude")


async def test_post_needs_session_and_csrf(h: Harness, pool: asyncpg.Pool, pw_hash: str) -> None:
    async with h.client() as anon:
        assert (await anon.post("/api/v1/runs", json={"query": "x"})).status_code == 401
    async with logged_in(h, pool, pw_hash, "zz-run-a") as c:
        r = await c.post("/api/v1/runs", json={"query": "x"})
        assert r.status_code == 403 and r.json()["code"] == "CSRF_FAILED"


async def test_events_sequence(h: Harness, pool: asyncpg.Pool, pw_hash: str) -> None:
    h.plans.append(
        {
            "steps": [
                call("mail.send", {"to": {"literal": "a@b.co"}}, "m"),
                answer({"literal": "Sent."}),
            ]
        }
    )
    h.fw.results = [ToolCallResult("pending_approval", approval_id="ap_1"), allowed("v9")]
    async with logged_in(h, pool, pw_hash, "zz-run-a") as c:
        run_id = (await h.post(c)).json()["run_id"]
        for _ in range(100):
            if (
                await pool.fetchval("SELECT status::text FROM runs WHERE id=$1", run_id)
                == "waiting_approval"
            ):
                break
            await asyncio.sleep(0.05)
        await h.idle()
        await h.app.state.run_service.resume_run(run_id, "ap_1", "approved")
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
    # the planner's own answer text was stored as a firewall value (derived from the query, so the
    # firewall labels it) and the answer event names it, never holds it
    assert h.fw.derived == [(["v_query"], "Sent.", "text", "composed", run_id)]
    answer_refs = await pool.fetchval(
        "SELECT refs FROM run_events WHERE run_id=$1 AND kind='answer'", run_id
    )
    assert [r["value_id"] for r in json.loads(answer_refs)] == ["v_lit1"]
    assert "Sent." not in answer_refs


async def test_events_never_content(h: Harness, pool: asyncpg.Pool, pw_hash: str) -> None:
    h.plans.append(
        {
            "steps": [
                call("mail.search", {"query": {"literal": CANARY}}, "r"),
                answer({"ref": "$r"}),
            ]
        }
    )
    h.fw.results = [allowed("v1")]
    sub = h.redis.pubsub()
    await sub.psubscribe("warden:run:*")  # before the POST: nothing published is missed
    async with logged_in(h, pool, pw_hash, "zz-run-a") as c:
        r = await h.post(c)
        run_id = r.json()["run_id"]
        await h.idle()
    rows = await pool.fetch("SELECT * FROM run_events WHERE run_id=$1", run_id)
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
    # the answer itself was produced (the canary reached the run's answer, not the trace)
    assert await pool.fetchval("SELECT status::text FROM runs WHERE id=$1", run_id) == "completed"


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


async def test_restart_marks_interrupted(h: Harness, pool: asyncpg.Pool, agent: str) -> None:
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


async def test_events_append_only_and_gapless(h: Harness, pool: asyncpg.Pool, agent: str) -> None:
    rid = f"run_zz_{uuid.uuid4().hex[:10]}"
    await pool.execute(
        "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, mode, source)"
        " VALUES ($1, $2, 'sec', '\\x00', 'warden', 'web') ON CONFLICT DO NOTHING",
        rid,
        agent,
    )
    base = await pool.fetchval("SELECT count(*) FROM run_events WHERE run_id=$1", rid)
    seqs = await asyncio.gather(*(h.events.emit(rid, "plan") for _ in range(15)))
    assert sorted(seqs) == list(range(base + 1, base + 16))
    first = await h.events.emit(rid, "run_ended", decision="failed")
    assert first > 0 and await h.events.emit(rid, "run_ended") == 0  # a run ends once
    for sql in (
        "UPDATE run_events SET code = 'x' WHERE run_id = $1",
        "DELETE FROM run_events WHERE run_id = $1",
    ):
        with pytest.raises(asyncpg.PostgresError):
            await pool.execute(sql, rid)
    with pytest.raises(asyncpg.PostgresError):
        await pool.execute("TRUNCATE run_events")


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


async def test_runs_refused_until_the_startup_sweep_is_done(
    h: Harness, pool: asyncpg.Pool, pw_hash: str
) -> None:
    """A run posted while the startup sweep has not finished is refused with nothing recorded (so
    the sweep can never fail a live run of this process); after it, runs start normally."""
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


async def test_worker_ends_failed_and_cancelled_runs() -> None:
    from warden_api.web.worker import RunWorker

    seen: list[tuple[str, str]] = []

    async def failed(code: str) -> None:
        seen.append(("failed", code))

    async def boom() -> None:
        raise RuntimeError("x")

    async def hold() -> None:
        await asyncio.sleep(30)

    async def never() -> None:
        return None

    w = RunWorker(1)
    w.submit("r1", boom, failed)
    await asyncio.sleep(0.05)
    assert seen == [("failed", "INTERNAL_ERROR")]
    w.submit("r2", hold, failed)  # takes the only slot
    w.submit("r3", never, failed)  # queued
    await asyncio.sleep(0.05)
    await w.close()
    assert ("failed", "RUN_INTERRUPTED") in seen and w.active() == 0

    async def bad_handler(code: str) -> None:
        raise RuntimeError("handler")

    w2 = RunWorker(1)
    w2.submit("r4", boom, bad_handler)  # a failing handler is logged, never escapes the task
    await asyncio.sleep(0.05)
    assert w2.active() == 0
