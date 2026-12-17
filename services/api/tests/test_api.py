from collections.abc import AsyncIterator

import httpx
import pytest
import respx
from warden_api.main import create_app
from warden_api.skills import Skill
from warden_common.errors import WardenError
from warden_common.service_token import verify

FW = "http://firewall:8080"


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(
        firewall_url=FW,
        secret="test-secret",
        check_postgres=_ok,
        check_redis=_ok,
        check_skills_fn=_ok_skills,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://api"
    ) as c:
        yield c


async def _ok() -> None:
    return None


async def _ok_skills(_: list[Skill]) -> None:
    return None


async def test_health_and_readyz(client: httpx.AsyncClient, respx_mock: respx.MockRouter) -> None:
    # test_healthz
    assert (await client.get("/healthz")).status_code == 200

    # test_readyz_firewall_down
    respx_mock.get(f"{FW}/readyz").respond(503)
    r = await client.get("/readyz")
    assert r.status_code == 503
    assert r.json()["code"] == "FIREWALL_UNAVAILABLE"

    # test_readyz_ok
    respx_mock.get(f"{FW}/readyz").respond(200)
    assert (await client.get("/readyz")).status_code == 200

    # test_debug_trace
    route = respx_mock.get(f"{FW}/v1/whoami").respond(200, json={"caller": "api"})
    r = await client.post("/v1/debug/trace")
    assert r.status_code == 200
    body = r.json()
    assert body["firewall_caller"] == "api"
    assert isinstance(body["trace_id"], str)
    auth = route.calls.last.request.headers["authorization"]
    assert auth.startswith("Bearer ")
    assert verify(auth.removeprefix("Bearer "), "test-secret", "firewall") == "api"


def test_refuses_to_start_without_a_distinct_cli_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WARDEN_SERVICE_SECRET", "api-key")
    monkeypatch.delenv("WARDEN_SERVICE_SECRET_CLI")
    with pytest.raises(RuntimeError, match="WARDEN_SERVICE_SECRET_CLI is required"):
        create_app()  # no silent fallback to the api's own key on :8000
    monkeypatch.setenv("WARDEN_SERVICE_SECRET_CLI", "api-key")
    with pytest.raises(RuntimeError, match="must differ"):
        create_app()
    monkeypatch.setenv("WARDEN_SERVICE_SECRET_CLI", "cli-key")
    create_app()


async def test_readyz_skills_invalid_names_the_skill(respx_mock: respx.MockRouter) -> None:
    async def bad(_: list[Skill]) -> None:
        raise WardenError("SKILLS_INVALID", "skill mail: tool mail.read_email is not approved", 503)

    app = create_app(
        firewall_url=FW,
        secret="test-secret",
        check_postgres=_ok,
        check_redis=_ok,
        check_skills_fn=bad,
    )
    respx_mock.get(f"{FW}/readyz").respond(200)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://api"
    ) as c:
        r = await c.get("/readyz")
    assert r.status_code == 503
    assert r.json()["code"] == "SKILLS_INVALID" and "skill mail" in r.json()["message"]


async def test_readyz_reports_the_skill_fallback_state(
    client: httpx.AsyncClient, respx_mock: respx.MockRouter
) -> None:
    respx_mock.get(f"{FW}/readyz").respond(200)
    r = await client.get("/readyz")
    assert r.json()["skill_fallback"] == "off"  # no startup embedding ran: keyword-only
