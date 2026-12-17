"""Schema integration tests; need the compose postgres (`make up-infra && make migrate`)."""

import os
from collections.abc import AsyncIterator

import asyncpg
import pytest

pytestmark = pytest.mark.integration

DEFAULT_URL = "postgres://warden:warden-dev-only@localhost:5432/warden_test?sslmode=disable"

SPEC_TABLES = {
    "principals", "group_members", "policy_bundles", "agents", "sandbox_profiles",
    "tool_servers", "tool_definitions", "tool_sinks", "tool_definition_observations",
    "runs", "capability_tokens", "plans", "values", "value_lineage", "tool_calls",
    "policy_decisions", "audit_anchors", "approvals", "sandbox_executions",
    "egress_events", "security_events", "documents", "chunks", "eval_runs",
    "served_models", "model_benchmarks", "llm_calls", "user_sessions",
}  # fmt: skip


def _url() -> str:
    url = os.environ.get("WARDEN_TEST_DATABASE_URL", DEFAULT_URL)
    # Compose hostname is not resolvable from the host; the DB is published on localhost.
    return url.replace("@postgres:", "@localhost:")


@pytest.fixture
async def tx() -> AsyncIterator[asyncpg.Connection]:
    conn = await asyncpg.connect(_url())
    t = conn.transaction()
    await t.start()
    try:
        yield conn
    finally:
        await t.rollback()
        await conn.close()


async def _fixtures(c: asyncpg.Connection) -> None:
    await c.execute(
        "INSERT INTO principals (id, kind, name) VALUES ('p1','user','u'),('a1','agent','a')"
    )
    await c.execute(
        "INSERT INTO policy_bundles (id,name,version,rego_uri,data_json,sha256,created_by)"
        " VALUES ('b1','n','1','s3://x','{}','\\x00','p1')"
    )
    await c.execute(
        "INSERT INTO agents (id,owner_id,purpose,policy_bundle_id,gateway_key_alias)"
        " VALUES ('a1','p1','t','b1','k')"
    )
    await c.execute(
        "INSERT INTO runs (id,agent_id,user_id,policy_bundle_sha) VALUES ('r1','a1','p1','\\x00')"
    )
    await c.execute(
        "INSERT INTO policy_decisions (run_id,stage,effect,reasons,policy_bundle_sha,input_sha256,"
        "input_redacted,latency_us,chain_seq,row_hash)"
        " VALUES ('r1','S1','allow','{}','\\x00','\\x00','{}',1,0,'\\x00')"
    )


async def test_tables_and_extensions_exist(tx: asyncpg.Connection) -> None:
    # was test_extensions
    rows = await tx.fetch("SELECT extname FROM pg_extension")
    assert {"vector", "pgcrypto"} <= {r["extname"] for r in rows}

    # was test_all_tables_exist
    rows = await tx.fetch(
        "SELECT table_name FROM information_schema.tables WHERE table_schema='public'"
    )
    assert SPEC_TABLES <= {r["table_name"] for r in rows}


@pytest.mark.parametrize(
    "stmt",
    ["UPDATE policy_decisions SET effect='allow'", "DELETE FROM policy_decisions",
     "TRUNCATE policy_decisions CASCADE"],
)  # fmt: skip
async def test_policy_decisions_append_only(tx: asyncpg.Connection, stmt: str) -> None:
    await _fixtures(tx)
    with pytest.raises(asyncpg.RaiseError, match="append-only"):
        await tx.execute(stmt)


@pytest.mark.parametrize(
    ("provider", "cost"), [("ollama", "0.01"), ("anthropic", "0"), ("claude-max", "0.01")]
)
async def test_llm_calls_cost_must_be_zero(
    tx: asyncpg.Connection, provider: str, cost: str
) -> None:
    with pytest.raises(asyncpg.CheckViolationError):
        await tx.execute(
            "INSERT INTO llm_calls (role,provider,model,cost_usd) VALUES ('planner',$1,'m',$2::numeric)",
            provider,
            cost,
        )


async def test_policy_decisions_plain_truncate_rejected(tx: asyncpg.Connection) -> None:
    # Plain TRUNCATE is stopped earlier by the approvals FK; CASCADE (above) hits the trigger.
    await _fixtures(tx)
    with pytest.raises(
        asyncpg.PostgresError,
        match="cannot truncate a table referenced in a foreign key constraint",
    ):
        await tx.execute("TRUNCATE policy_decisions")


async def test_values_requires_content(tx: asyncpg.Connection) -> None:
    await _fixtures(tx)
    with pytest.raises(asyncpg.CheckViolationError):
        await tx.execute(
            'INSERT INTO "values" (id,run_id,producer_kind,integrity,confidentiality,readers,'
            "value_type,content_sha256,expires_at,content_len)"
            " VALUES ('v1','r1','user_query','trusted','internal','{}','text','\\x00',now(),0)"
        )
