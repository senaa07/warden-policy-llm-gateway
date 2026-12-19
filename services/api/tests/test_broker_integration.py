"""Broker core against warden_test (own schema, removed afterwards) and the test Redis (db 14, own key
prefix). Leases are short (0.3 s); nothing sleeps long."""

import asyncio
import os
import uuid
from collections.abc import AsyncIterator

import asyncpg
import pytest
from warden_api.run_steps import RunSteps

pytestmark = pytest.mark.integration

DEFAULT_URL = "postgres://warden:warden-dev-only@localhost:5432/warden_test?sslmode=disable"
BASE_REDIS = os.environ.get("WARDEN_TEST_REDIS_URL", "redis://localhost:6379/15").rsplit("/", 1)[0]
REDIS_URL = f"{BASE_REDIS}/14"

RUN_STEPS_SQL = """
CREATE TABLE run_steps (
  run_id text NOT NULL, seq int NOT NULL, stage text NOT NULL,
  status text NOT NULL CHECK (status IN ('ready','working','done','dead')),
  attempts int NOT NULL DEFAULT 0, owner uuid, lease_until timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(), started_at timestamptz, finished_at timestamptz,
  PRIMARY KEY (run_id, seq));
CREATE UNIQUE INDEX run_steps_one_live ON run_steps (run_id) WHERE status IN ('ready','working');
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
    return RunSteps(pool, lease_s=0.3, max_attempts=3)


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
    # the publish never happened: the ready row is what the reconciler finds
    got = await steps.unpublished(older_than_s=0)
    assert [(s.run_id, s.seq, s.stage) for s in got] == [("r2", 2, "plan")]
    assert await steps.unpublished(older_than_s=60) == []
    d = await steps.claim("r2", 2)
    assert d is not None
    assert await steps.finish(d, None) == 0
    assert await steps.unpublished(older_than_s=0) == []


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
    assert c is not None and await steps.retry(c)
    again = await steps.claim("r4", 1)
    assert again is not None and again.attempt == 1
