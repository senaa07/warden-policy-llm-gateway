# ruff: noqa: F811, F401
"""Once a run has ended, its `run_steps` and LangGraph rows are deleted (`warden_api.run_cleanup`);
everything else about the run stays. Real warden_test Postgres and test Redis, no stack. The sweep
and race tests use a schema of their own: `sweep` is global and the database is shared."""

import asyncio
import sys
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import asyncpg
import pytest

sys.path.insert(
    0, str(Path(__file__).parent / "web")
)  # the web run fixtures are reused as they are

from run_fakes import allowed, answer, call, seed_approval
from test_cache_integration import cache, worker
from test_runs_integration import AGENT, Harness, agent, h, logged_in
from test_sessions_integration import db_url, pool, pw_hash, redis
from warden_api import run_cleanup
from warden_api.firewall_client import ToolCallResult
from warden_api.graph import CLAIM, LostClaim, postgres_checkpointer
from warden_api.run_steps import RunSteps
from warden_common.errors import WardenError

pytestmark = pytest.mark.integration

# table -> the column that holds the run id
FOUR = {
    "run_steps": "run_id",
    "checkpoints": "thread_id",
    "checkpoint_writes": "thread_id",
    "checkpoint_blobs": "thread_id",
}
NONE = dict.fromkeys(FOUR, 0)
SEED = {
    "run_steps": "INSERT INTO run_steps (run_id, seq, stage, status) VALUES ($1, 1, 'control', 'done')",
    "checkpoints": "INSERT INTO checkpoints (thread_id, checkpoint_id, checkpoint) VALUES ($1, '1', '{}')",
    "checkpoint_writes": "INSERT INTO checkpoint_writes (thread_id, checkpoint_id, task_id, idx,"
    " channel, blob) VALUES ($1, '1', 't', 0, 'c', '\\x00')",
    "checkpoint_blobs": "INSERT INTO checkpoint_blobs (thread_id, channel, version, type)"
    " VALUES ($1, 'c', '1', 'empty')",
}


def new_id() -> str:
    return f"run_zz_{uuid.uuid4().hex[:12]}"


async def left(pool: asyncpg.Pool, run_id: str) -> dict[str, int]:
    return {
        t: await pool.fetchval(f"SELECT count(*) FROM {t} WHERE {col} = $1", run_id)
        for t, col in FOUR.items()
    }


async def seed_rows(pool: asyncpg.Pool, run_id: str, *tables: str) -> None:
    for t in tables or tuple(FOUR):
        await pool.execute(SEED[t], run_id)


async def until(cond: Callable[[], Awaitable[bool]], what: str, timeout: float = 8) -> None:
    end = asyncio.get_running_loop().time() + timeout
    while not await cond():
        assert asyncio.get_running_loop().time() < end, what
        await asyncio.sleep(0.02)


async def test_forget_run_refuses_live_runs_and_deletes_only_the_four_tables(
    pool: asyncpg.Pool, agent: str
) -> None:
    async with postgres_checkpointer(db_url()):  # creates the checkpoint tables when missing
        pass
    runs: list[str] = []

    async def run(status: str, ended: bool) -> str:
        rid = new_id()
        runs.append(rid)
        await pool.execute(
            "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, mode, source, status,"
            " ended_at) VALUES ($1, $2, 'sec', '\\x00', 'warden', 'service', $3::run_status,"
            " CASE WHEN $4 THEN now() END)",
            rid,
            AGENT,
            status,
            ended,
        )
        await seed_rows(pool, rid)
        return rid

    try:
        full = dict.fromkeys(FOUR, 1)
        for status, ended in (
            ("queued", False),
            ("running", False),
            ("waiting_approval", False),
            ("running", True),  # the firewall stamped the end, the api has not recorded it yet
            ("completed", False),
        ):
            rid = await run(status, ended)
            assert await run_cleanup.forget_run(pool, rid) is False, (status, ended)
            assert await left(pool, rid) == full, (status, ended)
        assert await run_cleanup.forget_run(pool, new_id()) is False

        other = await run("completed", True)
        for status in ("completed", "failed", "halted"):
            rid = await run(status, True)
            # everything else a run leaves behind
            await pool.execute(
                "INSERT INTO run_events (run_id, seq, kind) VALUES ($1, 1, 'plan')", rid
            )
            await pool.execute(
                "INSERT INTO plans (id, run_id, revision, plan_json, planner_model, valid)"
                " VALUES ($1, $2, 1, '{}', 'm', true)",
                f"plan_{rid}",
                rid,
            )
            for v in ("a", "b"):
                await pool.execute(
                    'INSERT INTO "values" (id, run_id, producer_kind, integrity, confidentiality,'
                    " readers, value_type, content_sha256, expires_at, inline_content, content_len)"
                    " VALUES ($1, $2, 'tool_output', 'trusted', 'internal', '{public}', 'json',"
                    " '\\x00', now() + interval '1 day', '\\x00', 1)",
                    f"v_{v}_{rid}",
                    rid,
                )
            await pool.execute(
                "INSERT INTO value_lineage (child_id, parent_id) VALUES ($1, $2)",
                f"v_b_{rid}",
                f"v_a_{rid}",
            )
            await seed_approval(pool, rid, f"ap_zz_{rid}", "approved")

            async def kept(rid: str = rid) -> list[str]:
                out: list[str] = []
                for t, where in (
                    ("runs", "id = $1"),
                    ("run_events", "run_id = $1"),
                    ("plans", "run_id = $1"),
                    ('"values"', "run_id = $1"),
                    ("value_lineage", "child_id = 'v_b_' || $1"),
                    ("policy_decisions", "run_id = $1"),
                    ("tool_calls", "run_id = $1"),
                ):
                    rows = await pool.fetch(f"SELECT x::text FROM {t} x WHERE {where}", rid)
                    assert rows, t
                    out += sorted(r[0] for r in rows)
                return out

            before = await kept()
            assert await run_cleanup.forget_run(pool, rid) is True, status
            assert await left(pool, rid) == NONE
            assert await kept() == before
        assert await left(pool, other) == full
    finally:  # leave nothing another test's worker or sweep would pick up
        await pool.execute(
            "UPDATE runs SET status = 'failed', error = 'TEST_CLEANUP', ended_at = now()"
            " WHERE id = ANY($1) AND status IN ('queued', 'running', 'waiting_approval')",
            runs,
        )
        for t, col in FOUR.items():
            await pool.execute(f"DELETE FROM {t} WHERE {col} = ANY($1)", runs)


@pytest.fixture
async def real_saver(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[None]:
    """The web harness with the real Postgres (fenced) checkpointer instead of the in-memory one:
    ask for this fixture BEFORE `h`."""
    async with postgres_checkpointer(db_url()) as saver:
        monkeypatch.setattr("test_runs_integration.InMemorySaver", lambda: saver)
        yield


async def status_of(pool: asyncpg.Pool, run_id: str) -> tuple[str, str | None]:
    row = await pool.fetchrow("SELECT status::text s, error FROM runs WHERE id = $1", run_id)
    assert row is not None
    return row["s"], row["error"]


async def reaches(h: Harness, run_id: str, status: str) -> None:
    async def there() -> bool:
        return (await status_of(h.pool, run_id))[0] == status

    await until(there, f"{run_id} not {status}")


async def forgotten(h: Harness, run_id: str) -> None:
    async def gone() -> bool:
        return await left(h.pool, run_id) == NONE

    await until(gone, f"rows of {run_id} are still there: {await left(h.pool, run_id)}")


async def answer_of(c: Any, run_id: str) -> dict[str, Any]:
    body: dict[str, Any] = (await c.get(f"/api/v1/runs/{run_id}")).json()
    for i, p in enumerate(body["answer_parts"]):
        shown = await c.get(f"/api/v1/runs/{run_id}/values/{p['value_id']}?part={i}")
        assert shown.json()["state"] == "shown", shown.text
    return body


SEND = {
    "steps": [
        call("mail.send", {"to": {"literal": "a@b.co"}}, "m"),
        answer({"literal": "Sent."}),
    ]
}


async def pause(h: Harness, c: Any) -> tuple[str, str]:
    """A web run waiting at an approval. Its rows are all there."""
    ap = f"ap_zz_{uuid.uuid4().hex[:10]}"
    h.plans[:] = [SEND]
    h.fw.results = [
        ToolCallResult("pending_approval", approval_id=ap, kind="approver"),
        allowed("v9"),
    ]
    run_id = str((await h.post(c)).json()["run_id"])
    await reaches(h, run_id, "waiting_approval")
    await h.idle()
    return run_id, ap


async def test_web_runs_leave_no_rows_and_late_messages_do_nothing(
    real_saver: None, h: Harness, pw_hash: str
) -> None:
    pool, wr = h.pool, h.web.state.web_runs
    h.content.default = "text"
    async with logged_in(h, pool, pw_hash, "zz-run-a") as c:
        h.plans[:] = [{"steps": [answer({"literal": "ok"})]}]
        plain = (await h.post(c)).json()["run_id"]
        await reaches(h, plain, "completed")
        await forgotten(h, plain)
        seen = await answer_of(c, plain)
        assert seen["status"] == "completed" and seen["answer_parts"]

        for decision, end in (
            ("approved", ("completed", None)),
            ("rejected", ("failed", "APPROVAL_REJECTED")),
        ):
            run_id, ap = await pause(h, c)
            before = await left(pool, run_id)
            assert before["run_steps"] and before["checkpoints"], before
            # one save per node, not one per value it wrote (`durability="exit"`): only the paused
            # node has writes of its own
            assert before["checkpoint_writes"] <= 2, before
            assert await run_cleanup.forget_run(pool, run_id) is False
            assert await left(pool, run_id) == before  # paused: every row kept
            await seed_approval(pool, run_id, ap, decision)
            await h.app.state.run_service.resume_run(run_id, ap, decision)
            await reaches(h, run_id, end[0])
            await h.idle()
            assert await status_of(pool, run_id) == end
            await forgotten(h, run_id)
            if decision == "approved":
                assert (await answer_of(c, run_id))["answer_parts"]

        # ended from outside its step (time limit) while the step is still held at the planner
        h.plans[:] = [{"steps": [answer({"literal": "late"})]}]
        h.gate.clear()
        slow = (await h.post(c)).json()["run_id"]

        async def planning() -> bool:
            return slow in h.planners

        await until(planning, "the planner was not reached")
        await pool.execute(
            "UPDATE run_steps SET created_at = now() - interval '2 h' WHERE run_id = $1", slow
        )
        await wr.runner.reconcile()
        h.gate.set()
        await h.idle()

        async def no_task() -> bool:
            return not wr.runner._active

        await until(no_task, "the old worker did not stop")
        assert await status_of(pool, slow) == ("failed", "RUN_TIMEOUT")
        await forgotten(h, slow)

        # duplicate and late messages (and a late resume) for a forgotten run
        async def events() -> int:
            return int(
                await pool.fetchval("SELECT count(*) FROM run_events WHERE run_id = $1", run_id)
            )

        h.fw.results = [allowed("v9")]  # a tool call would take it
        h.planners.clear()
        calls = (list(h.fw.started), list(h.fw.ended), len(h.fw.derived))
        ended, n, view = await status_of(pool, run_id), await events(), await answer_of(c, run_id)
        stages = ("control", "plan", "extract", "tool")

        async def acked() -> bool:
            depths = [await wr.runner.broker.depth(s) for s in stages]
            return all(d["waiting"] == d["pending"] == 0 for d in depths) and not wr.runner._active

        # twice, one round after the other; each message its own (run, seq), because the runner
        # takes a pair it already holds for its own message again
        for _ in range(2):
            for seq in range(1, 9):
                await wr.runner.broker.publish(stages[seq % 4], run_id, seq)
            await until(acked, "a late message was not acknowledged")
        with pytest.raises(WardenError):
            await h.app.state.run_service.resume_run(run_id, ap, "approved")
        await h.idle()
        assert await left(pool, run_id) == NONE
        assert len(h.fw.results) == 1 and not h.planners
        assert (list(h.fw.started), list(h.fw.ended), len(h.fw.derived)) == calls
        assert (await status_of(pool, run_id), await events()) == (ended, n)
        assert await answer_of(c, run_id) == view


async def test_a_failing_cleanup_never_changes_the_runs_result(
    real_saver: None, h: Harness, pw_hash: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    real, asked = run_cleanup.forget_run, []

    async def broken(pool: Any, run_id: str) -> bool:
        asked.append(run_id)
        raise asyncpg.PostgresError("cleanup is down")

    for name, mod in list(sys.modules.items()):  # however the caller imported it
        if name.startswith("warden_api") and getattr(mod, "forget_run", None) is real:
            monkeypatch.setattr(mod, "forget_run", broken)
    h.content.default = "text"
    async with logged_in(h, h.pool, pw_hash, "zz-run-a") as c:
        h.plans[:] = [{"steps": [answer({"literal": "ok"})]}]
        run_id = (await h.post(c)).json()["run_id"]
        await reaches(h, run_id, "completed")
        await h.idle()

        async def tried() -> bool:
            return run_id in asked

        await until(tried, "the run's end did not call forget_run")
        assert await status_of(h.pool, run_id) == ("completed", None)
        assert (await answer_of(c, run_id))["answer_parts"]
        assert await h.kinds(run_id) == ["working", "plan", "answer", "run_ended"]
        assert (await left(h.pool, run_id))["checkpoints"]  # left for the sweep
        # an approval run too: the failure does not reach the resume
        paused, ap = await pause(h, c)
        await seed_approval(h.pool, paused, ap, "approved")
        await h.app.state.run_service.resume_run(paused, ap, "approved")
        await reaches(h, paused, "completed")
        await h.idle()
        assert await status_of(h.pool, paused) == ("completed", None)
    for rid in (run_id, paused):
        assert await real(h.pool, rid) is True and await left(h.pool, rid) == NONE


ISOLATED_SQL = """
CREATE TYPE run_status AS ENUM
  ('queued','running','waiting_approval','completed','failed','halted');
CREATE TABLE runs (
  id text PRIMARY KEY, status run_status NOT NULL DEFAULT 'running', ended_at timestamptz,
  driver text NOT NULL DEFAULT 'api', source text NOT NULL DEFAULT 'web', error text);
CREATE TABLE run_steps (LIKE public.run_steps INCLUDING ALL);
"""


@asynccontextmanager
async def isolated() -> AsyncIterator[tuple[asyncpg.Pool, str]]:
    """A schema holding only runs and run_steps: (pool on it, its checkpointer URL)."""
    schema = f"zz_cleanup_{uuid.uuid4().hex[:8]}"
    admin = await asyncpg.connect(db_url())
    await admin.execute(f"CREATE SCHEMA {schema}")
    try:
        async with asyncpg.create_pool(
            db_url(), min_size=1, max_size=8, server_settings={"search_path": schema}
        ) as p:
            await p.execute(ISOLATED_SQL)
            yield p, f"{db_url()}&options=-csearch_path%3D{schema}"
    finally:
        await admin.execute(f"DROP SCHEMA {schema} CASCADE")
        await admin.close()


async def new_run(
    pool: asyncpg.Pool, status: str, ended_s: float | None = None, driver: str = "api"
) -> str:
    """`ended_s`: how long ago the run's end was stamped (None: not stamped)."""
    rid = new_id()
    await pool.execute(
        "INSERT INTO runs (id, status, ended_at, driver) VALUES ($1, $2::run_status,"
        " now() - make_interval(secs => $3), $4)",
        rid,
        status,
        ended_s,
        driver,
    )
    return rid


def checkpoint(n: str) -> Any:
    return {
        "v": 4,
        "id": n,
        "ts": "t",
        "channel_values": {"c": ["x"]},  # not a plain value: it goes to checkpoint_blobs
        "channel_versions": {"c": "1"},
        "versions_seen": {},
    }


async def test_lost_worker_writes_nothing_and_a_concurrent_write_leaves_no_rows() -> None:
    async with isolated() as (pool, url), postgres_checkpointer(url) as saver:
        steps = RunSteps(pool)

        async def working_run() -> tuple[str, Any, Any]:
            """A run a worker holds, with one checkpoint and its writes."""
            rid = await new_run(pool, "running")
            assert await steps.create(rid, 1, "control")
            claim = await steps.claim(rid, 1)
            assert claim is not None
            CLAIM.set((rid, 1, claim.owner))  # tasks started from here inherit it
            cfg: Any = {"configurable": {"thread_id": rid, "checkpoint_ns": ""}}
            cfg = await saver.aput(cfg, checkpoint("1"), {}, {"c": "1"})
            await saver.aput_writes(cfg, [("c", 1)], "t1")
            assert all((await left(pool, rid)).values())
            return rid, cfg, claim

        async def end(rid: str) -> None:  # ended from outside while the worker still works
            await pool.execute(
                "UPDATE runs SET status = 'failed', ended_at = now() WHERE id = $1", rid
            )

        token = CLAIM.set(None)
        try:
            rid, cfg, _ = await working_run()
            await end(rid)
            assert await run_cleanup.forget_run(pool, rid) is True
            for late in (
                saver.aput(cfg, checkpoint("2"), {}, {"c": "2"}),
                saver.aput_writes(cfg, [("c", 2)], "t2"),
            ):
                with pytest.raises(LostClaim):
                    await late
            assert await left(pool, rid) == NONE

            # a write in progress: it holds the step's row as FencedSaver does, and writes only after
            # the cleanup has started. The cleanup must wait for it and delete what it wrote.
            rid, _, claim = await working_run()
            await end(rid)
            async with pool.acquire() as conn, conn.transaction():
                await conn.fetchval(
                    "SELECT 1 FROM run_steps WHERE run_id = $1 AND owner = $2 FOR UPDATE",
                    rid,
                    claim.owner,
                )
                cleanup = asyncio.create_task(run_cleanup.forget_run(pool, rid))
                await asyncio.sleep(0.3)
                await conn.execute(
                    "INSERT INTO checkpoints (thread_id, checkpoint_id, checkpoint)"
                    " VALUES ($1, '9', '{}')",
                    rid,
                )
                await conn.execute(SEED["checkpoint_writes"], rid)
                assert not cleanup.done(), "the cleanup did not wait for the writer"
            assert await asyncio.wait_for(cleanup, 5) is True
            assert await left(pool, rid) == NONE

            for i in range(25):  # and for real, in both orders
                rid, cfg, _ = await working_run()
                await end(rid)

                async def write(cfg: Any = cfg) -> None:
                    nxt = await saver.aput(cfg, checkpoint("2"), {}, {"c": "2"})
                    await saver.aput_writes(nxt, [("c", 2)], "t2")

                jobs = [write(), run_cleanup.forget_run(pool, rid)]
                got = await asyncio.wait_for(
                    asyncio.gather(*(jobs if i % 2 else jobs[::-1]), return_exceptions=True), 10
                )
                assert all(g is None or g is True or isinstance(g, LostClaim) for g in got), got
                assert await left(pool, rid) == NONE, got
        finally:
            CLAIM.reset(token)


async def test_sweep_removes_leftovers_of_ended_runs_only() -> None:
    # without the checkpoint tables (a database where no checkpointer ever ran)
    async with isolated() as (pool, _):
        a, b = await new_run(pool, "completed", 900), await new_run(pool, "failed", 900)
        for rid in (a, b):
            await seed_rows(pool, rid, "run_steps")
        assert await run_cleanup.forget_run(pool, a) is True
        assert await run_cleanup.sweep(pool) == 1
        assert await pool.fetchval("SELECT count(*) FROM run_steps") == 0

    async with isolated() as (pool, url):
        async with postgres_checkpointer(url):
            pass

        async def left_over(
            status: str, ended_s: float | None, driver: str = "api", *tables: str
        ) -> str:
            rid = await new_run(pool, status, ended_s, driver)
            await seed_rows(pool, rid, *tables)
            return rid

        due = [
            await left_over("completed", 600),
            await left_over("failed", 600, "api", "run_steps"),  # any one table is "still has rows"
            await left_over("halted", 600, "api", "checkpoints"),
            await left_over("completed", 7200, "eval"),
        ]
        young = await left_over("completed", 60)
        eval_young = await left_over("completed", 1800, "eval")
        live = [
            await left_over("queued", None),
            await left_over("running", None),
            await left_over("running", 7200),
            await left_over("waiting_approval", None),
            await left_over("completed", None),
        ]
        await new_run(pool, "completed", 7200)  # no rows left: not counted

        async def rows(ids: list[str]) -> int:
            return sum([any((await left(pool, i)).values()) for i in ids])

        assert await run_cleanup.sweep(pool, limit=2) == 2
        assert await rows(due) == 2
        assert await run_cleanup.sweep(pool) == 2
        assert await rows(due) == 0
        assert await run_cleanup.sweep(pool) == 0
        assert await rows([young, eval_young, *live]) == 7
        assert await run_cleanup.sweep(pool, older_than_s=10) == 1  # not the young eval run
        assert await rows([young]) == 0 and await rows([eval_young, *live]) == 6

        more = [await left_over("completed", 600) for _ in range(20)]
        counts = await asyncio.wait_for(
            asyncio.gather(run_cleanup.sweep(pool), run_cleanup.sweep(pool)), 15
        )
        assert sum(counts) >= len(more) and await rows(more) == 0
        assert await rows(live) == len(live)
