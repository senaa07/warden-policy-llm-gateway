"""Catalog query against the real schema; needs the compose postgres (`make up-infra && make migrate`)."""

import os
from collections.abc import AsyncIterator
from typing import Any

import asyncpg
import pytest
from warden_api.catalog import load_catalog

pytestmark = pytest.mark.integration

DEFAULT_URL = "postgres://warden:warden-dev-only@localhost:5432/warden_test?sslmode=disable"


@pytest.fixture
async def tx() -> AsyncIterator[asyncpg.Connection]:
    url = os.environ.get("WARDEN_TEST_DATABASE_URL", DEFAULT_URL).replace(
        "@postgres:", "@localhost:"
    )
    conn = await asyncpg.connect(url)
    t = conn.transaction()
    await t.start()
    try:
        yield conn
    finally:
        await t.rollback()
        await conn.close()


async def _seed(c: asyncpg.Connection) -> None:
    await c.execute("INSERT INTO principals (id, kind, name) VALUES ('zz-p','user','u')")
    await c.execute("INSERT INTO sandbox_profiles (id) VALUES ('zz-sp')")
    await c.execute(
        "INSERT INTO tool_servers (id,name,transport,image_digest,sandbox_profile_id,owner_id)"
        " VALUES ('zzmail','zzmail','stdio','sha256:x','zz-sp','zz-p')"
    )


async def _tool(
    c: asyncpg.Connection, name: str, version: int, status: str, desc: str, schema: str = "{}"
) -> None:
    """Rows shaped like the firewall registry's: tool_name is `server.tool`."""
    args: list[Any] = [f"zz-{name}-{version}", f"zzmail.{name}", version, desc, schema, status]
    await c.execute(
        "INSERT INTO tool_definitions (id,server_id,tool_name,version,description,input_schema,"
        "definition_sha256,risk,status) VALUES ($1,'zzmail',$2,$3,$4,$5::jsonb,'\\x00','low',"
        "$6::tool_status)",
        *args,
    )


async def test_catalog_pins_and_plans_record_skills(tx: asyncpg.Connection) -> None:
    # test_catalog_has_approved_pinned_tools_under_the_firewall_pin_key
    await _seed(tx)
    await _tool(tx, "ok", 1, "approved", "pinned ok", '{"type": "object"}')
    await _tool(tx, "pend", 1, "pending_review", "pending")
    await _tool(tx, "quar", 1, "quarantined", "quarantined")
    await _tool(tx, "old", 1, "retired", "retired")
    # Rug pull: the approved v1 is quarantined and the changed v2 awaits review: tool drops out.
    await _tool(tx, "pull", 1, "quarantined", "old pinned")
    await _tool(tx, "pull", 2, "pending_review", "malicious live description")
    # Re-approved after review: the latest approved version wins.
    await _tool(tx, "newer", 1, "retired", "v1 text")
    await _tool(tx, "newer", 2, "approved", "v2 text")
    cat = await load_catalog(tx)
    mine = {n: t for n, t in cat.tools.items() if n.startswith("zzmail.")}
    assert sorted(mine) == ["zzmail.newer", "zzmail.ok"]  # server prefix not doubled
    assert mine["zzmail.ok"].description == "pinned ok"
    assert dict(mine["zzmail.ok"].input_schema) == {"type": "object"}
    assert mine["zzmail.newer"].description == "v2 text"
    assert all(not n.startswith("zzmail.zzmail.") for n in cat.tools)

    # test_plans_record_skills_and_method: The graph's own INSERT against the real schema (migration 20261218000002).
    from warden_api.graph import PLAN_INSERT

    await tx.execute("INSERT INTO principals (id, kind, name) VALUES ('zz-u','user','u')")
    await tx.execute("INSERT INTO principals (id, kind, name) VALUES ('zz-a','agent','a')")
    await tx.execute(
        "INSERT INTO agents (id, owner_id, purpose, policy_bundle_id, gateway_key_alias)"
        " VALUES ('zz-a','zz-u','t','bundle:none','none')"
    )
    await tx.execute(
        "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha) VALUES"
        " ('zz-run','zz-a','zz-u','\\x00')"
    )
    args = ["zz-plan", "zz-run", 1, "{}", "planner-local", True, "[]"]
    await tx.execute(PLAN_INSERT, *args, ["mail", "calendar"], "embedding")
    row = await tx.fetchrow("SELECT skills, skills_method FROM plans WHERE id = 'zz-plan'")
    assert row is not None and list(row["skills"]) == ["mail", "calendar"]
    assert row["skills_method"] == "embedding"
    # every method the skill choice really returns must be storable
    from warden_api.skills import SkillIndex, load_skills, select_skills

    allt = ["rag.search", "mail.send_email"]
    for n, question in enumerate(("send a mail to a@acme.test", "qqq zzz")):
        sel = await select_skills(question, SkillIndex(load_skills()), allt, allt)
        assert sel.method == ("trigger", "default")[n]
        await tx.execute(
            PLAN_INSERT, f"zz-m{n}", "zz-run", 10 + n, "{}", "m", True, "[]", [], sel.method
        )
    with pytest.raises(asyncpg.CheckViolationError):
        await tx.execute(PLAN_INSERT, "zz-p2", "zz-run", 2, "{}", "m", True, "[]", [], "guess")
