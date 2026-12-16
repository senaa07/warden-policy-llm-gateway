"""POST /v1/runs auth and mode handling (no database: the agent and store are stubbed)."""

from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from warden_api.main import create_app
from warden_common.service_token import mint


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(secret="test-secret")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://api"
    ) as c:
        yield c


def auth(aud: str = "api") -> dict[str, str]:
    return {"Authorization": f"Bearer {mint('test-secret', 'cli', aud)}"}


BODY: dict[str, Any] = {"user": "priya", "query": "hi", "mode": "warden", "planner": "local"}


async def test_requires_service_token(client: httpx.AsyncClient) -> None:
    r = await client.post("/v1/runs", json=BODY)
    assert r.status_code == 401
    assert r.json()["code"] == "UNAUTHENTICATED"


async def test_wrong_audience_rejected(client: httpx.AsyncClient) -> None:
    r = await client.post("/v1/runs", json=BODY, headers=auth("firewall"))
    assert r.status_code == 401


async def test_unknown_mode_rejected(client: httpx.AsyncClient) -> None:
    r = await client.post("/v1/runs", json={**BODY, "mode": "other"}, headers=auth())
    assert r.status_code == 400
    assert r.json()["code"] == "UNKNOWN_MODE"
