"""Needs the compose postgres (`make up-infra && make migrate`)."""

import os
import uuid
from collections.abc import AsyncIterator

import asyncpg
import pytest
from warden_model_serving.registry import from_pool

pytestmark = pytest.mark.integration

DEFAULT_URL = "postgres://warden:warden-dev-only@localhost:5432/warden_test?sslmode=disable"


@pytest.fixture
async def pool() -> AsyncIterator[asyncpg.Pool]:
    # The compose hostname `postgres` only resolves inside the stack; tests run on the host.
    url = os.environ.get("WARDEN_TEST_DATABASE_URL", DEFAULT_URL).replace(
        "@postgres:", "@localhost:"
    )
    p = await asyncpg.create_pool(url, min_size=1, max_size=2)
    yield p
    await p.close()


async def test_principals_seeded(pool: asyncpg.Pool) -> None:
    ids = {r["id"] for r in await pool.fetch("SELECT id FROM principals")}
    assert {"sec", "priya", "alice"} <= ids


async def test_reload_and_quarantine(pool: asyncpg.Pool) -> None:
    tag = f"t-{uuid.uuid4().hex[:8]}:latest"
    mid = f"{tag}@abc123"
    await pool.execute(
        "INSERT INTO served_models (id, model_tag, pinned_digest, roles, status)"
        " VALUES ($1, $2, 'sha256:abc123', ARRAY['embedder'], 'approved')",
        mid,
        tag,
    )
    try:
        reg = from_pool(pool)
        await reg.reload()
        m = next(x for x in reg.approved() if x.id == mid)
        assert m.id == mid
        await reg.quarantine(m, "sha256:def456")
        status = await pool.fetchval("SELECT status::text FROM served_models WHERE id = $1", mid)
        assert status == "quarantined"
        n = await pool.fetchval(
            "SELECT count(*) FROM security_events WHERE kind = 'model_drift'"
            " AND details->>'model_id' = $1 AND severity = 'high'",
            mid,
        )
        assert n == 1
    finally:
        await pool.execute("DELETE FROM security_events WHERE details->>'model_id' = $1", mid)
        await pool.execute("DELETE FROM served_models WHERE id = $1", mid)
