from collections.abc import AsyncIterator

import httpx
import pytest
import respx
from warden_api.main import create_app
from warden_common.service_token import verify

FW = "http://firewall:8080"


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(
        firewall_url=FW,
        secret="test-secret",
        check_postgres=_ok,
        check_redis=_ok,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://api"
    ) as c:
        yield c


async def _ok() -> None:
    return None


async def test_healthz(client: httpx.AsyncClient) -> None:
    assert (await client.get("/healthz")).status_code == 200


async def test_readyz_firewall_down(
    client: httpx.AsyncClient, respx_mock: respx.MockRouter
) -> None:
    respx_mock.get(f"{FW}/readyz").respond(503)
    r = await client.get("/readyz")
    assert r.status_code == 503
    assert r.json()["code"] == "FIREWALL_UNAVAILABLE"


async def test_readyz_ok(client: httpx.AsyncClient, respx_mock: respx.MockRouter) -> None:
    respx_mock.get(f"{FW}/readyz").respond(200)
    assert (await client.get("/readyz")).status_code == 200


async def test_debug_trace(client: httpx.AsyncClient, respx_mock: respx.MockRouter) -> None:
    route = respx_mock.get(f"{FW}/v1/whoami").respond(200, json={"caller": "api"})
    r = await client.post("/v1/debug/trace")
    assert r.status_code == 200
    body = r.json()
    assert body["firewall_caller"] == "api"
    assert isinstance(body["trace_id"], str)
    auth = route.calls.last.request.headers["authorization"]
    assert auth.startswith("Bearer ")
    assert verify(auth.removeprefix("Bearer "), "test-secret", "firewall") == "api"
