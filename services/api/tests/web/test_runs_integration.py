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
import redis.asyncio as aioredis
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
from warden_common.errors import WardenError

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
        """Nothing waiting and nothing executing, three looks in a row (a run between the queue and
        the worker is in neither)."""
        wr = self.web.state.web_runs
        calm = 0
        for _ in range(400):
            quiet = wr.worker.active() == 0 and (await wr.queue.counts())["waiting"] == 0
            calm = calm + 1 if quiet else 0
            if calm >= 3:
                return
            await asyncio.sleep(0.05)
        raise AssertionError("worker did not go idle")

    async def kinds(self, run_id: str) -> list[str]:
        rows = await self.pool.fetch(
            "SELECT kind FROM run_events WHERE run_id = $1 ORDER BY seq", run_id
        )
        return [r["kind"] for r in rows]


async def clean_queue(pool: asyncpg.Pool, redis: Any) -> None:
    for key in await redis.keys("warden:q:*"):
        await redis.delete(key)
    await pool.execute(
        "UPDATE runs SET status = 'failed', error = 'TEST_CLEANUP', ended_at = now(),"
        " queued_query = NULL WHERE status = 'queued'"
    )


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

    def build(
        firewall: FakeFW, poll_s: float = 3600, start_workers: bool = True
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
            WebSettings((ORIGIN,)),
            a.state.run_service,
            a.state.started,
            sealer=a.state.sealer,
        )
        for _, old in started:  # a restart: the old process takes no more runs from the queue
            old.state.web_runs.worker.stop()
        if start_workers:
            w.state.web_runs.start(a.state.started)  # the lifespan does not run under ASGITransport
        started.append((a, w))
        return a, w

    await clean_queue(pool, redis)  # a clean queue: other tests leave waiting runs behind
    app, web = build(fw)
    app.state.started.set()  # the lifespan (and its sweep) does not run under ASGITransport
    yield Harness(pool, redis, app, fw, web, events, plans, planners, gate, build)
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
        h.fw.results = [ToolCallResult("pending_approval", approval_id="ap_1"), allowed("v9")]
        seq_run = (await h.post(c)).json()["run_id"]
        for _ in range(100):
            st = await pool.fetchval("SELECT status::text FROM runs WHERE id=$1", seq_run)
            if st == "waiting_approval":
                break
            await asyncio.sleep(0.05)
        await h.idle()
        await h.app.state.run_service.resume_run(seq_run, "ap_1", "approved")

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
    assert [r["seq"] for r in rows] == list(range(1, 8))  # gapless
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


async def test_queue_order_limit_and_reconcile(
    h: Harness, pool: asyncpg.Pool, redis: Any, pw_hash: str
) -> None:
    """Fair turns across users, a full queue refuses and leaves no open row, a flushed Redis is
    refilled in order without duplicates, and the position follows the turn order."""
    _, web = quiet(h)
    wr = web.state.web_runs
    wr.queue.max_waiting = 4
    h.plans[:] = [{"steps": [answer({"literal": "ok"})]}]
    ids: dict[str, list[str]] = {"zz-run-a": [], "zz-run-b": []}
    async with (
        logged_in(h, pool, pw_hash, "zz-run-a") as a,
        logged_in(h, pool, pw_hash, "zz-run-b") as b,
    ):
        for uid, c in (("zz-run-a", a), ("zz-run-a", a), ("zz-run-a", a), ("zz-run-b", b)):
            ids[uid].append((await h.post(c)).json()["run_id"])
        a1, a2, a3 = ids["zz-run-a"]
        (b1,) = ids["zz-run-b"]
        before = await pool.fetchval("SELECT count(*) FROM runs WHERE status = 'queued'")
        full = await h.post(b)  # the 5th: over the limit of 4
        assert full.status_code == 503 and full.json()["code"] == "QUEUE_FULL"
        assert await pool.fetchval("SELECT count(*) FROM runs WHERE status = 'queued'") == before
        refused = await pool.fetchrow(
            "SELECT status::text s, error, queued_query FROM runs WHERE user_id = 'zz-run-b'"
            " AND error = 'QUEUE_FULL'"
        )
        assert refused is not None and refused["s"] == "failed" and refused["queued_query"] is None
        assert await h.kinds(
            await pool.fetchval(
                "SELECT id FROM runs WHERE user_id = 'zz-run-b' AND error = 'QUEUE_FULL'"
                " ORDER BY started_at DESC LIMIT 1"
            )
        ) == ["run_ended"]  # the refused run's stream ends too

        q = wr.queue
        assert [await q.position(r) for r in (a1, a2, a3, b1)] == [1, 3, 4, 2]
        await redis.flushdb()  # Redis lost everything (not the other tests' keys: they re-create)
        assert await q.dequeue() is None
        assert (
            await q.reconcile(pool) == 0
        )  # rows younger than 3 s are their own enqueue's business
        await pool.execute(
            "UPDATE runs SET queued_at = queued_at - interval '10 s' WHERE id = ANY($1)",
            [a1, a2, a3, b1],
        )
        assert await q.reconcile(pool) == 4 and await q.reconcile(pool) == 0  # no duplicates
        assert (await q.counts())["waiting"] == 4
        assert [await q.dequeue() for _ in range(5)] == [a1, b1, a2, a3, None]

        # a cancelled run is never resurrected
        assert (await a.post(f"/api/v1/runs/{a2}/cancel", headers=await csrf(a))).status_code == 200
        assert await q.reconcile(pool) == 3  # a1, b1, a3 are queued rows again; a2 is not
        assert (await q.counts())["waiting"] == 3

        # Redis down: 503 QUEUE_UNAVAILABLE, the row is ended, nothing is left to be started
        good = q._r
        q._r = aioredis.from_url("redis://127.0.0.1:1/0")
        try:
            down = await h.post(b)
        finally:
            await q._r.aclose()
            q._r = good
        assert down.status_code == 503 and down.json()["code"] == "QUEUE_UNAVAILABLE"
        assert (
            await pool.fetchval(
                "SELECT count(*) FROM runs WHERE status = 'queued' AND user_id = 'zz-run-b'"
            )
            == 1
        )  # only b1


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
        ok, off, susp, bad, moved, held, stuck = [
            (await h.post(c, f"question {i}")).json()["run_id"] for i in range(7)
        ]
        assert (await row_of(pool, ok))["queued_query"] is not None  # sealed, never plain
        assert b"question" not in bytes((await row_of(pool, ok))["queued_query"])
        await asyncio.gather(*(wr.run_one(ok) for _ in range(12)))
        r = await row_of(pool, ok)
        assert (r["s"], r["queued_query"]) == ("completed", None) and h.fw.ended.count(ok) == 1

        await pool.execute("UPDATE principals SET disabled_at = now() WHERE id = 'zz-run-a'")
        try:
            await wr.run_one(off)
        finally:
            await pool.execute("UPDATE principals SET disabled_at = NULL WHERE id = 'zz-run-a'")
        await pool.execute("UPDATE agents SET suspended_at = now() WHERE id = $1", agent)
        try:
            await wr.run_one(susp)
        finally:
            await pool.execute("UPDATE agents SET suspended_at = NULL WHERE id = $1", agent)
        await pool.execute(
            "UPDATE runs SET queued_query = '\\x00' || queued_query WHERE id = $1", bad
        )
        await wr.run_one(bad)  # the sealed blob was damaged
        for rid, code in (
            (off, "USER_DISABLED"),
            (susp, "AGENT_SUSPENDED"),
            (bad, "QUESTION_UNREADABLE"),
        ):
            r = await row_of(pool, rid)
            assert (r["s"], r["error"], r["queued_query"]) == ("failed", code, None)
            assert h.fw.ended.count(rid) == 1
            assert await h.kinds(rid) == ["run_ended"]
        # the bundle changed while the run waited: it starts under the one in force now
        await pool.execute("UPDATE policy_bundles SET sha256 = '\\x07' WHERE id = $1", BUNDLE)
        try:
            await wr.run_one(moved)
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
            await wr.run_one(stuck)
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
        await wr.run_one(off)  # a second claim of an ended run does nothing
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
        pos = (await a.get(f"/api/v1/runs/{rid}")).json()
        assert pos["status"] == "queued" and pos["queue_position"] == 1
        r = await a.post(url, headers=await csrf(a))
        assert r.status_code == 200 and r.json()["error_code"] == "RUN_CANCELLED"
        row = await row_of(pool, rid)
        assert (row["s"], row["error"], row["queued_query"]) == ("failed", "RUN_CANCELLED", None)
        assert await h.kinds(rid) == ["run_ended"]
        again = await a.post(url, headers=await csrf(a))
        assert (again.status_code, again.json()["code"]) == (409, "NOT_QUEUED")
        assert (await a.get(f"/api/v1/runs/{rid}")).json()["queue_position"] is None
    await pool.execute(
        "UPDATE principals SET attributes = '{\"roles\": [\"employee\"]}' WHERE id = 'zz-run-b'"
    )


async def test_worker_survives_failures_and_idles() -> None:
    """A queue that fails, and a run that raises, never end a worker; with nothing queued the worker
    waits in the queue's blocking call instead of spinning."""
    from warden_api.web.worker import RunWorker

    class Q:
        def __init__(self) -> None:
            self.items = ["boom", "ok"]
            self.fail = 2
            self.dequeues = 0
            self.waits = 0

        async def waiting(self) -> int:
            if self.fail:
                self.fail -= 1
                raise ConnectionError("redis down")
            return len(self.items)

        async def dequeue(self) -> str | None:
            self.dequeues += 1
            return self.items.pop(0) if self.items else None

        async def wait(self) -> None:
            self.waits += 1
            await asyncio.sleep(0.2)

    seen: list[str] = []

    async def run_one(run_id: str) -> None:
        seen.append(run_id)
        if run_id == "boom":
            raise RuntimeError("x")

    q = Q()
    waiting_at_check: list[int] = []

    async def precheck() -> None:  # the firewall is down for the first look
        waiting_at_check.append(len(q.items))
        if len(waiting_at_check) == 1:
            raise WardenError("FIREWALL_UNAVAILABLE", "down", 503)

    w = RunWorker(1)
    w.start(q, run_one, None, precheck)  # type: ignore[arg-type]
    await asyncio.sleep(3.5)
    assert waiting_at_check[:2] == [2, 2]  # nothing was taken from the queue while it failed
    assert seen == ["boom", "ok"] and q.waits >= 1
    n = q.dequeues
    await asyncio.sleep(0.5)
    assert q.dequeues - n <= 4  # blocked in wait(), not polling
    await w.close()
    assert w.active() == 0
