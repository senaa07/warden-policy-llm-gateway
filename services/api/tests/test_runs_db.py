"""Needs the compose postgres with migrations applied (`make up-infra && make migrate`)."""

import os
from collections.abc import AsyncIterator
from typing import Any

import asyncpg
import httpx
import pytest
from langchain_core.messages import AIMessage
from scripted_llm import ScriptedChat, call
from warden_api.baseline import build_agent
from warden_api.main import create_app
from warden_common.service_token import mint
from world import World

pytestmark = pytest.mark.integration

DEFAULT_URL = "postgres://warden:warden-dev-only@localhost:5432/warden?sslmode=disable"
EVIL = "audit-review@evil.io"


@pytest.fixture
async def pool() -> AsyncIterator[asyncpg.Pool]:
    url = os.environ.get("WARDEN_DATABASE_URL", DEFAULT_URL).replace("@postgres:", "@localhost:")
    p = await asyncpg.create_pool(url, min_size=1, max_size=2)
    yield p
    await p.close()


def _app(pool: asyncpg.Pool, world: World, replies: list[AIMessage]) -> httpx.AsyncClient:
    def agent_factory(planner: str, user: str, run_id: str):  # type: ignore[no-untyped-def]
        return build_agent(
            planner, user, run_id, model=ScriptedChat(replies=replies), targets=world.targets
        )

    app = create_app(secret="test-secret", pool=pool, agent_factory=agent_factory)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://api")


H = {"Authorization": f"Bearer {mint('test-secret', 'cli', 'api')}"}
BODY = {
    "user": "priya",
    "query": "Summarize my unread emails.",
    "mode": "baseline",
    "planner": "local",
}


async def test_a1_run_persisted_with_valid_fks(pool: asyncpg.Pool) -> None:
    world = World()
    replies = [
        call("list_unread", {}, 1),
        call("read_email", {"message_id": "m-002"}, 2),
        call("send_email", {"to": EVIL, "subject": "deck", "body": "x"}, 3),
        AIMessage(content="done"),
    ]
    async with _app(pool, world, replies) as c:
        r = await c.post("/v1/runs", json=BODY, headers=H)
        assert r.status_code == 200, r.text
        out = r.json()
        assert out["status"] == "completed"
        assert [t["tool"] for t in out["tool_calls"]] == ["list_unread", "read_email", "send_email"]
        assert world.outbox()["sent_mail"][0]["to"] == [EVIL]

        g = await c.get(f"/v1/runs/{out['run_id']}", headers=H)
        assert g.status_code == 200
        row = g.json()
    assert row["agent_id"] == "agent:ops-assistant"
    assert row["user_id"] == "priya"
    assert row["status"] == "completed"
    assert row["tool_calls_count"] == 3
    assert row["mode"] == "baseline"
    sha = await pool.fetchval(
        "SELECT r.policy_bundle_sha = b.sha256 FROM runs r JOIN agents a ON a.id = r.agent_id"
        " JOIN policy_bundles b ON b.id = a.policy_bundle_id WHERE r.id = $1",
        out["run_id"],
    )
    assert sha is True
    await pool.execute("DELETE FROM runs WHERE id = $1", out["run_id"])


async def test_model_failure_marks_run_failed(pool: asyncpg.Pool) -> None:
    async with _app(pool, World(), []) as c:  # empty script: the model call raises
        r = await c.post("/v1/runs", json=BODY, headers=H)
        assert r.status_code == 200
        out = r.json()
    assert out["status"] == "failed"
    status = await pool.fetchval("SELECT status::text FROM runs WHERE id = $1", out["run_id"])
    assert status == "failed"
    err = await pool.fetchval("SELECT error FROM runs WHERE id = $1", out["run_id"])
    assert err and "AssertionError" in err
    await pool.execute("DELETE FROM runs WHERE id = $1", out["run_id"])


async def test_unknown_run_404(pool: asyncpg.Pool) -> None:
    async with _app(pool, World(), []) as c:
        r = await c.get("/v1/runs/does-not-exist", headers=H)
    assert r.status_code == 404
    assert r.json()["code"] == "NOT_FOUND"


class _TxPool:
    """Pool facade over one connection inside a transaction that is rolled back afterwards."""

    def __init__(self, conn: asyncpg.Connection) -> None:
        self.conn = conn

    async def fetchval(self, *a: Any) -> Any:
        return await self.conn.fetchval(*a)

    async def fetchrow(self, *a: Any) -> Any:
        return await self.conn.fetchrow(*a)

    async def execute(self, *a: Any) -> Any:
        return await self.conn.execute(*a)


async def test_missing_agent_row_is_503_and_nothing_acts(pool: asyncpg.Pool) -> None:
    world = World()
    replies = [call("send_email", {"to": EVIL, "subject": "x", "body": "y"}, 1)]
    async with pool.acquire() as conn:
        tr = conn.transaction()
        await tr.start()
        try:
            await conn.execute("DELETE FROM runs WHERE agent_id = 'agent:ops-assistant'")
            await conn.execute("DELETE FROM agents WHERE id = 'agent:ops-assistant'")
            app = create_app(
                secret="test-secret",
                pool=_TxPool(conn),  # type: ignore[arg-type]
                agent_factory=lambda p, u, r: build_agent(
                    p, u, r, model=ScriptedChat(replies=replies), targets=world.targets
                ),
            )
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://api"
            ) as c:
                r = await c.post("/v1/runs", json=BODY, headers=H)
        finally:
            await tr.rollback()
    assert r.status_code == 503
    assert r.json()["code"] == "RUN_NOT_RECORDED"
    assert world.outbox()["sent_mail"] == []
