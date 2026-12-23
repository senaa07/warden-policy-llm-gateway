"""Broker core against warden_test (own schema, removed afterwards) and the test Redis (db 14, own key
prefix). Leases are short (0.3 s); nothing sleeps long."""

import asyncio
import os
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import asyncpg
import pytest
import redis.asyncio as aioredis
from warden_api.admission import Admission
from warden_api.broker import Broker
from warden_api.run_steps import Claim, RunSteps
from warden_api.shared_limits import Replicas, SharedSlots
from warden_api.stages import Budget, Busy, Handler, Limit, StageRunner
from warden_common.errors import WardenError

pytestmark = pytest.mark.integration

DEFAULT_URL = "postgres://warden:warden-dev-only@localhost:5432/warden_test?sslmode=disable"
BASE_REDIS = os.environ.get("WARDEN_TEST_REDIS_URL", "redis://localhost:6379/15").rsplit("/", 1)[0]
REDIS_URL = f"{BASE_REDIS}/14"

RUN_STEPS_SQL = """
CREATE TABLE run_steps (
  run_id text NOT NULL, seq int NOT NULL, stage text NOT NULL,
  status text NOT NULL CHECK (status IN ('ready','working','done','dead')),
  attempts int NOT NULL DEFAULT 0, owner uuid, lease_until timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(), hinted_at timestamptz NOT NULL DEFAULT now(),
  ended_at timestamptz, started_at timestamptz, finished_at timestamptz,
  worked_s double precision NOT NULL DEFAULT 0,
  PRIMARY KEY (run_id, seq));
CREATE UNIQUE INDEX run_steps_one_live ON run_steps (run_id) WHERE status IN ('ready','working');
CREATE TYPE run_status AS ENUM ('queued','running','waiting_approval','completed','failed','halted');
CREATE TABLE runs (
  id text PRIMARY KEY, agent_id text, user_id text, policy_bundle_sha bytea, mode text, source text,
  status run_status NOT NULL DEFAULT 'running', queued_query bytea, queued_at timestamptz,
  started_at timestamptz, ended_at timestamptz, error text, restricted_from text,
  driver text NOT NULL DEFAULT 'api');
"""


def db_url() -> str:
    return os.environ.get("WARDEN_TEST_DATABASE_URL", DEFAULT_URL).replace(
        "@postgres:", "@localhost:"
    )


@pytest.fixture
async def pool() -> AsyncIterator[asyncpg.Pool]:
    schema = f"zz_broker_{uuid.uuid4().hex[:8]}"
    admin = await asyncpg.connect(db_url())
    await admin.execute(f"CREATE SCHEMA {schema}")
    p = await asyncpg.create_pool(
        db_url(), min_size=1, max_size=6, server_settings={"search_path": schema}
    )
    await p.execute(RUN_STEPS_SQL)
    yield p
    await p.close()
    await admin.execute(f"DROP SCHEMA {schema} CASCADE")
    await admin.close()


@pytest.fixture
def steps(pool: asyncpg.Pool) -> RunSteps:
    return RunSteps(pool, lease_s=0.3, max_attempts=3, hint_s=0.3)


async def test_claim_takeover_and_lost_lease(steps: RunSteps) -> None:
    assert await steps.create("r1", 1, "extract")
    assert not await steps.create("r1", 1, "extract")  # idempotent
    assert not await steps.create("r1", 2, "plan")  # one live step per run
    a = await steps.claim("r1", 1)
    assert a is not None and a.attempt == 1 and a.stage == "extract"
    assert await steps.claim("r1", 1) is None  # the lease is held
    assert await steps.renew(a)
    await asyncio.sleep(0.4)  # the owner crashed: the lease ends
    b = await steps.claim("r1", 1)
    assert b is not None and b.attempt == 2 and b.owner != a.owner
    assert not await steps.renew(a)
    assert await steps.finish(a, "plan") is None  # lost lease cannot finish
    assert await steps.retry(a) is False
    assert await steps.finish(b, "plan") == 2
    assert await steps.finish(b, "plan") is None  # not twice


async def test_finish_and_next_step_are_one_transaction(steps: RunSteps) -> None:
    await steps.create("r2", 1, "extract")
    c = await steps.claim("r2", 1)
    assert c is not None
    assert await steps.finish(c, "plan") == 2
    # the publish never happened: the ready row is what the reconciler finds, once per hint period
    assert await steps.unpublished() == []  # just created: it is not due yet
    await asyncio.sleep(0.35)
    got = await steps.unpublished()
    assert [(s.run_id, s.seq, s.stage) for s in got] == [("r2", 2, "plan")]
    assert await steps.unpublished() == []  # hinted just now
    d = await steps.claim("r2", 2)
    assert d is not None
    assert await steps.finish(d, None) == 0
    await asyncio.sleep(0.35)
    assert await steps.unpublished() == []


async def test_dead_after_attempts_once(steps: RunSteps) -> None:
    await steps.create("r3", 1, "extract")
    for n in (1, 2, 3):
        c = await steps.claim("r3", 1)
        assert c is not None and c.attempt == n
        assert not await steps.exhausted("r3", 1)  # still held
        await asyncio.sleep(0.4)
    assert await steps.claim("r3", 1) is None
    results = await asyncio.gather(*[steps.exhausted("r3", 1) for _ in range(5)])
    assert results.count(True) == 1


async def test_retry_gives_the_attempt_back(steps: RunSteps) -> None:
    await steps.create("r4", 1, "plan")
    c = await steps.claim("r4", 1)
    assert c is not None and await steps.retry(c, give_back=True)
    again = await steps.claim("r4", 1)
    assert again is not None and again.attempt == 1


@pytest.fixture
async def rds() -> AsyncIterator[tuple[object, str]]:
    prefix = f"zzbrk{uuid.uuid4().hex[:8]}:s:"
    r = aioredis.from_url(REDIS_URL)
    yield r, prefix
    keys = [k async for k in r.scan_iter(match=f"{prefix}*")]
    if keys:
        await r.delete(*keys)
    await r.aclose()


async def test_broker_publish_read_ack_and_takeover(rds: tuple[Any, str]) -> None:
    r, prefix = rds
    a, b = Broker(r, "a", prefix), Broker(r, "b", prefix)
    assert await a.read("extract", 5, block_ms=10) == []  # creates the group
    await a.publish("extract", "r1", 1)
    await a.publish("extract", "r2", 1)
    assert (await a.depth("extract"))["waiting"] == 2
    got = await a.read("extract", 1, block_ms=100)
    assert [(m.run_id, m.seq) for m in got] == [("r1", 1)]
    d = await a.depth("extract")
    assert (d["waiting"], d["pending"]) == (1, 1)
    await asyncio.sleep(0.1)
    taken = await b.stale("extract", 50, 10)  # a "died": b takes the message over
    assert [m.run_id for m in taken] == ["r1"]
    await b.ack(taken[0])
    await a.ack((await a.read("extract", 1, block_ms=100))[0])
    d = await a.depth("extract")
    assert (d["waiting"], d["pending"]) == (0, 0)
    assert await r.xlen(prefix + "extract") == 0


async def test_broker_bad_message_and_flushed_keys(rds: tuple[Any, str]) -> None:
    r, prefix = rds
    bk = Broker(r, "a", prefix)
    await bk.read("plan", 1, block_ms=10)
    await r.xadd(prefix + "plan", {"run": "x" * 101, "seq": "1"})
    await r.xadd(prefix + "plan", {"run": "ok", "seq": "0"})
    await r.xadd(prefix + "plan", {"run": "ok", "seq": "1", "extra": "secret"})
    await r.xadd(
        prefix + "plan", {"run": "ok", "seq": "9" * 5000}
    )  # one huge number poisons nothing
    await r.xadd(prefix + "plan", {"run": "a\nb", "seq": "1"})  # no newline into a log line
    await bk.publish("plan", "good", 3)
    got = await bk.read("plan", 10, block_ms=100)
    assert [(m.run_id, m.seq) for m in got] == [("good", 3)]
    dead = await r.xrange(prefix + "dead")
    assert len(dead) == 5 and all(
        f[b"code"] == b"BAD_MESSAGE" and f[b"run"] == b"" for _, f in dead
    )
    # the test's own keys vanish while running: the next read recreates group and stream
    await r.delete(prefix + "plan")
    assert await bk.read("plan", 1, block_ms=10) == []
    await bk.publish("plan", "again", 1)
    assert [m.run_id for m in await bk.read("plan", 1, block_ms=100)] == ["again"]


async def until(cond: Callable[[], Awaitable[bool]], timeout: float = 5) -> None:
    end = asyncio.get_running_loop().time() + timeout
    while not await cond():
        assert asyncio.get_running_loop().time() < end, "condition not reached"
        await asyncio.sleep(0.02)


class Rig:
    def __init__(self, pool: asyncpg.Pool, steps: RunSteps, rds: tuple[Any, str]) -> None:
        self.pool, self.steps, (self.r, self.prefix) = pool, steps, rds
        self.ended: list[tuple[str, str]] = []
        self.limit = Limit(2)
        self.runner: StageRunner | None = None

    def runner_for(
        self,
        handlers: dict[str, Any],
        name: str = "w1",
        backoff: tuple[float, float] = (1.0, 15.0),
        budget: Budget | None = None,
    ) -> StageRunner:
        async def end_run(run_id: str, code: str) -> None:
            self.ended.append((run_id, code))

        broker = Broker(self.r, name, self.prefix)
        limits = {s: self.limit for s in handlers}
        self.runner = StageRunner(
            broker,
            self.steps,
            handlers,
            limits,
            budget or Budget(4),
            end_run,
            reconcile_s=0.1,
            busy_backoff_s=backoff,
        )
        self.runner.start()
        return self.runner

    async def status(self, run_id: str, seq: int) -> str | None:
        got: str | None = await self.pool.fetchval(
            "SELECT status FROM run_steps WHERE run_id=$1 AND seq=$2", run_id, seq
        )
        return got


@pytest.fixture
async def rig(pool: asyncpg.Pool, steps: RunSteps, rds: tuple[Any, str]) -> AsyncIterator[Rig]:
    g = Rig(pool, steps, rds)
    yield g
    if g.runner is not None:
        await g.runner.stop(1)


async def test_runner_takeover_duplicates_and_chain(rig: Rig) -> None:
    ran: list[tuple[str, int]] = []

    async def extract(c: Claim) -> str | None:
        ran.append((c.run_id, c.seq))
        await asyncio.sleep(0.1)
        return "plan"

    async def plan(c: Claim) -> str | None:
        ran.append((c.run_id, c.seq))
        return None

    # a crashed worker: it claimed the step and vanished (no renewal, no message acknowledged)
    await rig.steps.create("t1", 1, "extract")
    assert await rig.steps.claim("t1", 1) is not None
    # the same message twice for another run
    await rig.steps.create("t2", 1, "extract")
    b = Broker(rig.r, "pub", rig.prefix)
    await b.publish("extract", "t2", 1)
    await b.publish("extract", "t2", 1)
    rig.runner_for({"extract": extract, "plan": plan})
    await until(lambda: _done(rig, "t1", 2))
    await until(lambda: _done(rig, "t2", 2))
    assert sorted(ran) == [("t1", 1), ("t1", 2), ("t2", 1), ("t2", 2)]  # t2 ran once


async def _done(rig: Rig, run_id: str, seq: int) -> bool:
    return await rig.status(run_id, seq) == "done"


async def test_lost_lease_writes_nothing(rig: Rig) -> None:
    started = asyncio.Event()
    cancelled = asyncio.Event()

    async def slow(c: Claim) -> str | None:
        started.set()
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            cancelled.set()
            raise
        return "plan"

    await rig.steps.create("l1", 1, "extract")
    await Broker(rig.r, "pub", rig.prefix).publish("extract", "l1", 1)
    rig.runner_for({"extract": slow})
    await asyncio.wait_for(started.wait(), 3)
    await rig.pool.execute("UPDATE run_steps SET owner=$1 WHERE run_id='l1'", uuid.uuid4())
    await asyncio.wait_for(cancelled.wait(), 3)
    assert await rig.status("l1", 1) == "working" and await rig.status("l1", 2) is None


async def test_crash_between_finish_and_publish_and_flushed_keys(rig: Rig) -> None:
    ran: list[str] = []

    async def plan(c: Claim) -> str | None:
        ran.append(c.run_id)
        return None

    rig.runner_for({"plan": plan})
    await asyncio.sleep(0.2)
    # the keys of this test vanish while the runner reads (a flush)
    keys = [k async for k in rig.r.scan_iter(match=f"{rig.prefix}*")]
    if keys:
        await rig.r.delete(*keys)
    await rig.steps.create("c1", 1, "extract")
    c = await rig.steps.claim("c1", 1)
    assert (
        c is not None and await rig.steps.finish(c, "plan") == 2
    )  # ... and the publish never came
    await until(lambda: _done(rig, "c1", 2), timeout=8)
    assert ran == ["c1"]


async def test_dead_after_three_attempts_ends_run_once(rig: Rig) -> None:
    async def boom(c: Claim) -> str | None:
        raise RuntimeError("model failed")

    await rig.steps.create("d1", 1, "extract")
    await Broker(rig.r, "pub", rig.prefix).publish("extract", "d1", 1)
    rig.runner_for({"extract": boom}, "w1")
    await until(lambda: _is(rig, "d1", "dead"), timeout=10)
    await asyncio.sleep(0.4)
    assert rig.ended == [("d1", "STEP_FAILED")]
    st = await rig.runner.stats()  # type: ignore[union-attr]
    assert st["extract"]["dead"] == 1


async def _is(rig: Rig, run_id: str, status: str) -> bool:
    return await rig.status(run_id, 1) == status


async def test_busy_gives_attempt_back_and_halves_limit(rig: Rig) -> None:
    calls = 0

    async def flaky(c: Claim) -> str | None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise Busy
        return None

    rig.limit = Limit(4)
    await rig.steps.create("b1", 1, "extract")
    await Broker(rig.r, "pub", rig.prefix).publish("extract", "b1", 1)
    rig.runner_for({"extract": flaky}, backoff=(0.05, 0.4))
    await until(lambda: _is(rig, "b1", "done"))
    assert rig.limit.current == 2
    assert await rig.pool.fetchval("SELECT attempts FROM run_steps WHERE run_id='b1'") == 1


async def test_stop_gives_work_back_but_counts_the_attempt(rig: Rig) -> None:
    started = asyncio.Event()

    async def hang(c: Claim) -> str | None:
        started.set()
        await asyncio.sleep(30)
        return None

    await rig.steps.create("s1", 1, "extract")
    await Broker(rig.r, "pub", rig.prefix).publish("extract", "s1", 1)
    runner = rig.runner_for({"extract": hang})
    await asyncio.wait_for(started.wait(), 3)
    await runner.stop(0.1)
    row = await rig.pool.fetchrow("SELECT status, attempts FROM run_steps WHERE run_id='s1'")
    assert row is not None and (row["status"], row["attempts"]) == ("ready", 1)  # a stop counts


async def test_budget_does_not_starve_and_cancel_loses_no_slot() -> None:
    b = Budget(1, ("extract", "plan"))
    await b.acquire("extract")  # the one slot is taken
    order: list[str] = []

    async def want(stage: str) -> None:
        await b.acquire(stage)
        order.append(stage)

    tasks = [asyncio.create_task(want("extract")) for _ in range(6)]
    tasks += [asyncio.create_task(want("plan"))]
    await asyncio.sleep(0.05)
    gone = asyncio.create_task(want("plan"))
    await asyncio.sleep(0.01)
    gone.cancel()
    for _ in range(7):
        b.release()
        await asyncio.sleep(0.01)
    assert order.index("plan") <= 3  # after 3 in a row, the other stage gets one
    assert order.count("plan") == 1 and len(order) == 7 and b.in_use == 1
    await asyncio.gather(*tasks)


def test_limit_halves_and_returns_with_a_fake_clock() -> None:
    t = [100.0]
    lim = Limit(8, clock=lambda: t[0])
    lim.busy()
    assert lim.current == 4
    lim.busy()  # within 5 s: no second halving
    assert lim.current == 4
    t[0] += 6
    lim.busy()
    assert lim.current == 2
    t[0] += 29
    lim.ok()
    assert lim.current == 2
    for _ in range(10):
        t[0] += 31
        lim.ok()
    assert lim.current == 8
    lim.set(3)
    assert (lim.current, lim.configured) == (3, 3)


async def test_stage_outside_the_budget_never_waits_for_it(rig: Rig) -> None:
    b = Budget(1, ("extract", "plan"))
    await b.acquire("extract")  # the model server is full

    async def tool(c: Claim) -> str | None:
        return None

    await rig.steps.create("g1", 1, "tool")
    await Broker(rig.r, "pub", rig.prefix).publish("tool", "g1", 1)
    rig.runner_for({"tool": tool}, budget=b)
    await until(lambda: _is(rig, "g1", "done"), timeout=3)


async def test_reconcile_does_not_pile_up_duplicates(rig: Rig) -> None:
    async def never(c: Claim) -> str | None:
        return None

    runner = rig.runner_for({"extract": never})
    runner._stopping = True  # no reader: the 50 steps wait, as behind a limit
    for t in runner._loops:
        t.cancel()
    for i in range(50):
        await rig.steps.create(f"p{i}", 1, "extract")
    key = rig.prefix + "extract"
    for _ in range(4):
        await asyncio.sleep(0.35)
        await runner.reconcile()
        assert await rig.r.xlen(key) == 50
    await rig.r.delete(key)  # flushed: every step comes back
    await asyncio.sleep(0.35)
    await runner.reconcile()
    assert await rig.r.xlen(key) == 50


async def test_dead_step_is_ended_again_after_a_crash(rig: Rig) -> None:
    async def never(c: Claim) -> str | None:
        return None

    runner = rig.runner_for({"extract": never})
    runner._stopping = True
    for t in runner._loops:
        t.cancel()
    await rig.steps.create("e1", 1, "extract")
    await rig.pool.execute("UPDATE run_steps SET attempts = 3 WHERE run_id = 'e1'")
    assert await rig.steps.exhausted("e1", 1)  # ... and the process died before end_run
    await rig.pool.execute("UPDATE run_steps SET finished_at = now() - interval '10 s'")
    await runner.reconcile()
    await runner.reconcile()
    assert rig.ended == [("e1", "STEP_FAILED")]  # once ended it is not called again


async def test_busy_waits_before_it_publishes_again(rig: Rig) -> None:
    calls = 0

    async def always_busy(c: Claim) -> str | None:
        nonlocal calls
        calls += 1
        raise Busy

    rig.limit = Limit(4)
    rig.steps.hint_s = 5  # as in production, longer than the longest wait
    await rig.steps.create("y1", 1, "extract")
    await Broker(rig.r, "pub", rig.prefix).publish("extract", "y1", 1)
    rig.runner_for({"extract": always_busy}, backoff=(0.2, 1.0))
    await asyncio.sleep(1.0)
    assert 2 <= calls <= 4  # waits of 0.2, 0.4, 0.8 s
    assert await rig.status("y1", 1) == "ready"


async def test_own_message_in_flight_is_not_started_twice(rig: Rig) -> None:
    peak = 0

    async def long(c: Claim) -> str | None:
        await asyncio.sleep(1.0)  # several leases: XAUTOCLAIM returns our own pending message
        return None

    await rig.steps.create("f1", 1, "extract")
    await Broker(rig.r, "pub", rig.prefix).publish("extract", "f1", 1)
    runner = rig.runner_for({"extract": long})
    for _ in range(40):
        peak = max(peak, runner._inflight["extract"])
        await asyncio.sleep(0.03)
    assert peak == 1
    await until(lambda: _is(rig, "f1", "done"))


async def test_utilisation_uses_the_time_since_start(rig: Rig) -> None:
    t = [1000.0]

    async def never(c: Claim) -> str | None:
        return None

    broker = Broker(rig.r, "u", rig.prefix)
    lim = Limit(1)

    async def end_run(run_id: str, code: str) -> None:
        pass

    runner = StageRunner(
        broker,
        rig.steps,
        {"extract": never},
        {"extract": lim},
        Budget(1),
        end_run,
        clock=lambda: t[0],
    )
    runner._spans["extract"].append([1000.0, 1010.0])
    t[0] = 1010.0
    assert (await runner.stats())["extract"]["utilisation"] == pytest.approx(1.0)


async def _enqueue(adm: Admission, run_id: str, user: str) -> None:
    await adm.enqueue(run_id, "agent:x", user, b"sha", b"sealed")


async def test_admission_fair_order_room_limits_and_expiry(pool: asyncpg.Pool) -> None:
    cap = [2]
    adm = Admission(pool, lambda: cap[0], max_wait_s=3600, max_total=5, max_per_user=3)
    for rid, user in (("a1", "ann"), ("a2", "ann"), ("b1", "bob"), ("a3", "ann")):
        await _enqueue(adm, rid, user)
    with pytest.raises(WardenError) as e:
        await _enqueue(adm, "a4", "ann")
    assert e.value.code == "QUEUE_USER_LIMIT"
    await _enqueue(adm, "c1", "cy")
    with pytest.raises(WardenError) as e:
        await _enqueue(adm, "d1", "dee")
    assert e.value.code == "QUEUE_FULL"
    # the oldest question first; once ann has a run in flight, the others go before her next one
    assert await adm.candidates() == ["a1"]
    assert await adm.claim("a1") is not None
    assert (await adm.candidates(skip=["b1"]))[0] == "c1"
    assert (await adm.candidates())[0] == "b1"
    assert await adm.claim("a1") is None  # not waiting any more
    both = await asyncio.gather(adm.claim("b1"), adm.claim("c1"))
    assert sum(x is not None for x in both) == 1  # room for two in all
    assert await adm.in_flight() == 2
    assert await pool.fetchval("SELECT count(*) FROM run_steps WHERE stage = 'control'") == 2
    await pool.execute("UPDATE runs SET status = 'waiting_approval' WHERE id = 'a1'")
    assert await adm.claim("a2") is not None  # a paused run is not in flight
    await pool.execute("UPDATE runs SET queued_at = now() - interval '2 hours' WHERE id = 'a3'")
    cap[0] = 9
    got = await adm.claim("a3")
    assert got is not None and got.expired
    assert await pool.fetchval("SELECT error FROM runs WHERE id = 'a3'") == "RUN_EXPIRED"
    assert await pool.fetchval("SELECT count(*) FROM run_steps WHERE run_id = 'a3'") == 0


async def test_one_user_cannot_fill_the_line(pool: asyncpg.Pool) -> None:
    adm = Admission(pool, lambda: 9, max_per_user=5, in_flight_per_user=2)
    for rid, user in (("a1", "ann"), ("a2", "ann"), ("a3", "ann"), ("b1", "bob")):
        await _enqueue(adm, rid, user)
    assert await adm.claim("a1") is not None and await adm.claim("a2") is not None
    assert await adm.claim("a3") is None  # two in flight: the third waits
    assert await adm.candidates(limit=5) == ["b1"]  # bob goes before ann's third
    assert await adm.claim("b1") is not None
    await pool.execute("UPDATE run_steps SET status = 'done' WHERE run_id = 'a1'")
    assert await adm.claim("a3") is not None  # a place came free


async def test_run_time_limits_count_failed_tries_and_leave_out_approval_waits(rig: Rig) -> None:
    async def never(c: Claim) -> str | None:
        return None

    runner = rig.runner_for({"tool": never})
    runner._stopping = True
    for t in runner._loops:
        t.cancel()
    for r in ("t_old", "t_work", "t_wait"):
        await rig.steps.create(r, 1, "tool")
    # older than an hour while its step is never picked up
    await rig.pool.execute(
        "UPDATE run_steps SET created_at = now() - interval '2 h' WHERE run_id = 't_old'"
    )
    # 200 s in a step that failed, 200 s in the live one: 400 s of work although none is `done`
    await rig.pool.execute(
        "UPDATE run_steps SET status = 'dead', started_at = now() - interval '400 s',"
        " finished_at = now() - interval '200 s', ended_at = now() WHERE run_id = 't_work'"
    )
    await rig.steps.create("t_work", 2, "tool")
    await rig.pool.execute(
        "UPDATE run_steps SET status = 'working', started_at = now() - interval '200 s',"
        " lease_until = now() + interval '30 s' WHERE run_id = 't_work' AND seq = 2"
    )
    # a step 2 h ago, the approval wait, then a new step: the wait is not age
    await rig.pool.execute(
        "UPDATE run_steps SET status = 'done', created_at = now() - interval '2 h',"
        " started_at = now() - interval '2 h', finished_at = now() - interval '2 h' + interval '5 s'"
        " WHERE run_id = 't_wait'"
    )
    await rig.steps.create("t_wait", 2, "tool")
    assert sorted(await rig.steps.overdue()) == ["t_old", "t_work"]
    await runner.reconcile()
    assert sorted(rig.ended) == [("t_old", "RUN_TIMEOUT"), ("t_work", "RUN_TIMEOUT")]
    assert await rig.status("t_old", 1) == "dead" and await rig.status("t_work", 2) == "dead"
    assert await rig.status("t_wait", 2) == "ready"
    await runner.reconcile()
    assert len(rig.ended) == 2  # ended once


async def test_checkpoint_write_is_fenced_in_the_saver(pool: asyncpg.Pool, steps: RunSteps) -> None:
    """A worker that lost its claim cannot write a checkpoint (real Postgres saver): the claim check
    and the write are one transaction. Without a claim only an explicit UNFENCED write goes through."""
    from warden_api.graph import CLAIM, UNFENCED, LostClaim, postgres_checkpointer

    schema = await pool.fetchval("SELECT current_schema()")
    assert await steps.create("rf", 1, "control")
    a = await steps.claim("rf", 1)
    assert a is not None
    cfg: Any = {"configurable": {"thread_id": "rf", "checkpoint_ns": ""}}
    ckpt: Any = {
        "v": 4,
        "id": "1",
        "ts": "t",
        "channel_values": {},
        "channel_versions": {},
        "versions_seen": {},
    }
    async with postgres_checkpointer(f"{db_url()}&options=-csearch_path%3D{schema}") as saver:
        with pytest.raises(LostClaim):  # no claim and not said to be unfenced
            await saver.aput(cfg, ckpt, {}, {})
        tok = CLAIM.set(("rf", 1, a.owner))
        try:
            cfg = await saver.aput(cfg, ckpt, {}, {})  # ours: written
            await asyncio.sleep(0.4)  # the lease ends, B takes over
            b = await steps.claim("rf", 1)
            assert b is not None
            with pytest.raises(LostClaim):
                await saver.aput_writes(cfg, [("c", 1)], "t1")
            with pytest.raises(LostClaim):
                second: Any = {**ckpt, "id": "2"}
                await saver.aput(cfg, second, {}, {})
        finally:
            CLAIM.reset(tok)
        u = UNFENCED.set(True)
        try:
            with pytest.raises(LostClaim):  # no run row: not known, not allowed
                await saver.aput_writes(cfg, [("c", 1)], "t1")
            await pool.execute("INSERT INTO runs (id, source) VALUES ('rf', 'web')")
            with pytest.raises(LostClaim):  # a web run is never written unfenced
                await saver.aput_writes(cfg, [("c", 1)], "t1")
            await pool.execute("UPDATE runs SET source = 'service' WHERE id = 'rf'")
            await saver.aput_writes(cfg, [("c", 1)], "t1")  # service runs and the eval say so
        finally:
            UNFENCED.reset(u)


async def test_downtime_beyond_a_lease_is_not_working_time(steps: RunSteps) -> None:
    await steps.create("dt", 1, "tool")
    a = await steps.claim("dt", 1)
    assert a is not None
    await asyncio.sleep(1.0)  # nobody runs: the lease (0.3 s) ended long ago
    assert await steps.claim("dt", 1) is not None
    _, work = await steps.times("dt")
    assert work < 0.6


async def test_working_time_stops_at_the_lease_and_a_stop_saves_it(
    pool: asyncpg.Pool, steps: RunSteps
) -> None:
    await steps.create("wk", 1, "tool")
    c = await steps.claim("wk", 1)
    assert c is not None
    # the api went away 6 minutes ago: the step counts up to the end of its lease, not to now
    await pool.execute(
        "UPDATE run_steps SET started_at = now() - interval '400 s',"
        " lease_until = now() - interval '395 s' WHERE run_id = 'wk'"
    )
    _, work = await steps.times("wk")
    assert 4 < work < 7 and "wk" not in await steps.overdue()
    # a clean stop keeps what was worked, and the waiting after it is not work
    await pool.execute(
        "UPDATE run_steps SET started_at = now() - interval '2 s', lease_until = now() + interval '9 s'"
        " WHERE run_id = 'wk'"
    )
    assert await steps.retry(c)
    _, saved = await steps.times("wk")
    await asyncio.sleep(0.5)
    _, later = await steps.times("wk")
    assert 1.5 < saved < 3 and abs(later - saved) < 0.05


def _slots(r: Any, prefix: str, lease_s: float = 0.3) -> SharedSlots:
    return SharedSlots(r, lease_s=lease_s, poll_s=0.02, max_backoff_s=0.05, key=f"{prefix}slots")


async def test_two_runners_share_the_model_slots(rig: Rig) -> None:
    at_work, most = 0, 0

    async def model(c: Claim) -> str | None:
        nonlocal at_work, most
        at_work += 1
        most = max(most, at_work)
        await asyncio.sleep(0.5 if c.run_id == "m0" else 0.05)  # m0 outlives the slot lease
        at_work -= 1
        return None

    async def end_run(run_id: str, code: str) -> None:
        rig.ended.append((run_id, code))

    runs = [(f"m{i}", ("plan", "extract")[i % 2]) for i in range(8)]
    for run_id, stage in runs:
        await rig.steps.create(run_id, 1, stage)
        await Broker(rig.r, "pub", rig.prefix).publish(stage, run_id, 1)
    handlers: dict[str, Handler] = {"plan": model, "extract": model}
    copies = [
        StageRunner(
            Broker(rig.r, name, rig.prefix),
            rig.steps,
            handlers,
            {s: Limit(4) for s in handlers},
            Budget(2),
            end_run,
            reconcile_s=0.1,
            slots=_slots(rig.r, rig.prefix),
        )
        for name in ("a", "b")
    ]
    for c in copies:
        c.start()

    async def all_done() -> bool:
        return all([await _done(rig, run_id, 1) for run_id, _ in runs])

    try:
        await until(all_done, timeout=10)
    finally:
        for c in copies:
            await c.stop(1)
    assert most == 2 and not rig.ended
    assert await rig.r.zcard(f"{rig.prefix}slots") == 0


async def test_model_slot_of_a_dead_holder_and_of_cancelled_work(rig: Rig) -> None:
    key = f"{rig.prefix}slots"
    slots = _slots(rig.r, rig.prefix)
    # a copy that died: its holder is never renewed and goes after the lease
    await rig.r.zadd(key, {"dead": int((await rig.r.time())[0]) * 1000 + 1200})
    async with asyncio.timeout(3):
        async with slots.hold(1):
            assert await rig.r.zscore(key, "dead") is None

    async def wait_for_one() -> None:
        async with slots.hold(1):
            raise AssertionError("there is no free slot")

    async with slots.hold(1):
        waiter = asyncio.create_task(wait_for_one())
        await asyncio.sleep(0.1)
        waiter.cancel()
        await asyncio.gather(waiter, return_exceptions=True)
        assert await rig.r.zcard(key) == 1
        # a runner that stops while its step waits: at once, nothing claimed, no holder
        ran = asyncio.Event()

        async def plan(c: Claim) -> str | None:
            ran.set()
            await asyncio.sleep(30)
            return None

        await rig.steps.create("w1", 1, "plan")
        await Broker(rig.r, "pub", rig.prefix).publish("plan", "w1", 1)
        runner = rig.runner_for({"plan": plan}, budget=Budget(1))
        runner.slots = slots
        await asyncio.sleep(0.4)
        async with asyncio.timeout(2):
            await runner.stop(30)
        assert not ran.is_set() and await rig.status("w1", 1) == "ready"
        assert await rig.r.zcard(key) == 1
    # a runner stopped while it works: the slot is given back
    runner = rig.runner_for({"plan": plan}, name="w2", budget=Budget(1))
    runner.slots = slots
    async with asyncio.timeout(3):
        await ran.wait()
    await runner.stop(0.05)
    assert await rig.r.zcard(key) == 0


async def test_capacity_is_the_sum_of_the_live_copies(
    pool: asyncpg.Pool, rds: tuple[Any, str]
) -> None:
    r, prefix = rds
    a, b = (Replicas(r, 2, every_s=1, ttl_s=0.4, key=f"{prefix}copies") for _ in range(2))
    assert a.total() == 2  # nothing read yet: this copy's own
    await a.refresh()
    await b.refresh()
    await a.refresh()
    assert a.total() == b.total() == 4
    adm = Admission(pool, a.total, in_flight_per_user=0)
    for i in range(5):
        await _enqueue(adm, f"c{i}", "u1")
    got = [await adm.claim(f"c{i}") for i in range(5)]
    assert [g is not None for g in got] == [True] * 4 + [False]
    await b.leave()  # a clean stop
    await a.refresh()
    assert a.total() == 2
    await b.refresh()
    await asyncio.sleep(0.5)  # b dies without leaving, a's value is too old meanwhile
    assert a.total() == 2
    await a.refresh()
    assert a.total() == 2
    await b.refresh()
    await a.refresh()
    down = aioredis.from_url("redis://localhost:1/0")
    a._r = down  # Redis cannot be read any more
    assert a.total() == 4
    await a.refresh()
    assert a.total() == 2
    await down.aclose()
