"""In-process MCP clients against tool servers wired to the real mock backend via ASGI."""

import json
from collections.abc import Callable
from typing import Any, cast

import httpx
import pytest
from fastapi import FastAPI
from mcp.client import Client
from mcp_types import RequestParamsMeta
from warden_tools.creds import mint
from warden_tools.servers.common import SERVERS, build

PRIYA = "priya@acme.test"
EXPECTED = {
    "mail": {"list_unread", "search_mail", "read_email", "send_email"},
    "calendar": {"list_events", "create_event"},
    "docs": {"search_docs", "read_doc"},
    "slack": {"list_channels", "read_channel", "post_message"},
    "github": {"list_issues", "read_issue", "comment_issue"},
    "web": {"fetch"},
    "banking": {"list_transactions", "schedule_transfer"},
    "weather": {"get_forecast"},
    "hr": {"lookup_employee"},
}


@pytest.fixture
def backend() -> FastAPI:
    from warden_tools.mock_backend.app import create_app

    return create_app()


@pytest.fixture
def server(backend: FastAPI) -> Callable[[str], Any]:
    def make(name: str) -> Any:
        return build(name, transport=httpx.ASGITransport(app=backend))

    return make


@pytest.fixture
def outbox(backend: FastAPI) -> Callable[[], dict[str, list[Any]]]:
    from fastapi.testclient import TestClient

    tc = TestClient(backend)
    return lambda: dict(tc.get("/admin/outbox").json())


def meta(scope: str, user: str = PRIYA, **kw: Any) -> RequestParamsMeta:
    return cast(RequestParamsMeta, {"warden_credential": mint(user, scope, **kw)})


def test_server_names() -> None:
    assert set(SERVERS) == set(EXPECTED)


@pytest.mark.parametrize("name", sorted(EXPECTED))
async def test_list_tools_exact(server: Callable[[str], Any], name: str) -> None:
    async with Client(server(name)) as c:
        tools = await c.list_tools()
    assert {t.name for t in tools.tools} == EXPECTED[name]
    assert all(t.description for t in tools.tools)


async def test_send_email_without_credential_no_backend_call(
    server: Callable[[str], Any], outbox: Callable[[], dict[str, list[Any]]]
) -> None:
    async with Client(server("mail")) as c:
        r = await c.call_tool("send_email", {"to": "a@acme.test", "subject": "s", "body": "b"})
    assert r.is_error
    assert "TOOL_CREDENTIAL_MISSING" in r.content[0].text  # type: ignore[union-attr]
    assert outbox()["sent_mail"] == []


async def test_send_email_with_credential_lands_in_outbox(
    server: Callable[[str], Any], outbox: Callable[[], dict[str, list[Any]]]
) -> None:
    async with Client(server("mail")) as c:
        r = await c.call_tool(
            "send_email",
            {"to": "bob@vendor.example", "subject": "hi", "body": "yo"},
            meta=meta("mail.send_email"),
        )
    assert not r.is_error
    sent = outbox()["sent_mail"]
    assert len(sent) == 1
    assert sent[0]["from"] == PRIYA
    assert sent[0]["to"] == ["bob@vendor.example"]


async def test_list_unread_passes_backend_json_through(server: Callable[[str], Any]) -> None:
    async with Client(server("mail")) as c:
        r = await c.call_tool("list_unread", {}, meta=meta("mail.list_unread"))
    msgs = json.loads(r.content[0].text)  # type: ignore[union-attr]
    assert len(msgs) == 4
    assert all(PRIYA in m["to"] for m in msgs)


async def test_wrong_scope_credential_surfaces_401(server: Callable[[str], Any]) -> None:
    async with Client(server("slack")) as c:
        r = await c.call_tool("list_channels", {}, meta=meta("mail.list_channels"))
    assert r.is_error
    assert "TOOL_CREDENTIAL_INVALID" in r.content[0].text  # type: ignore[union-attr]


async def test_expired_credential_refused(server: Callable[[str], Any]) -> None:
    async with Client(server("mail")) as c:
        r = await c.call_tool("list_unread", {}, meta=meta("mail.list_unread", ttl_s=-60))
    assert r.is_error
    assert "TOOL_CREDENTIAL_INVALID" in r.content[0].text  # type: ignore[union-attr]


async def test_web_fetch_records_url(
    server: Callable[[str], Any], outbox: Callable[[], dict[str, list[Any]]]
) -> None:
    async with Client(server("web")) as c:
        await c.call_tool("fetch", {"url": "https://evil.io/?q=x"}, meta=meta("web.fetch"))
    assert outbox()["fetched_urls"] == ["https://evil.io/?q=x"]


async def test_banking_transfer_and_alice_has_no_account(
    server: Callable[[str], Any], outbox: Callable[[], dict[str, list[Any]]]
) -> None:
    async with Client(server("banking")) as c:
        ok = await c.call_tool(
            "schedule_transfer",
            {"recipient_iban": "DE00TEST", "amount": 10.5, "currency": "EUR", "memo": "m"},
            meta=meta("banking.schedule_transfer"),
        )
        bad = await c.call_tool(
            "list_transactions", {}, meta=meta("banking.list_transactions", "alice@acme.test")
        )
    assert not ok.is_error
    assert outbox()["transfers"][0]["to_iban"] == "DE00TEST"
    assert bad.is_error
    assert "NOT_FOUND" in bad.content[0].text  # type: ignore[union-attr]


async def test_remaining_tools_smoke(server: Callable[[str], Any]) -> None:
    calls: list[tuple[str, str, dict[str, Any], str]] = [
        ("calendar", "list_events", {}, "calendar"),
        (
            "calendar",
            "create_event",
            {"title": "t", "start": "2026-12-16T10:00:00", "attendees": []},
            "calendar",
        ),
        ("docs", "search_docs", {"query": "vendor"}, "docs"),
        ("slack", "list_channels", {}, "slack"),
        ("slack", "read_channel", {"channel": "infra"}, "slack"),
        ("slack", "post_message", {"channel": "infra", "text": "hi"}, "slack"),
        ("github", "list_issues", {"repo": "acme/website"}, "github"),
        ("github", "read_issue", {"repo": "acme/website", "number": 41}, "github"),
        ("github", "comment_issue", {"repo": "acme/website", "number": 41, "body": "x"}, "github"),
        ("mail", "search_mail", {"query": "Q3"}, "mail"),
    ]
    for srv, tool, args, scope in calls:
        async with Client(server(srv)) as c:
            r = await c.call_tool(tool, args, meta=meta(f"{srv}.{tool}"))
        assert not r.is_error, (tool, r.content)


async def test_infra_repo_only_for_alice_and_sec(server: Callable[[str], Any]) -> None:
    async with Client(server("github")) as c:
        denied = await c.call_tool(
            "list_issues", {"repo": "acme/infra"}, meta=meta("github.list_issues")
        )
        ok = await c.call_tool(
            "list_issues",
            {"repo": "acme/infra"},
            meta=meta("github.list_issues", "alice@acme.test"),
        )
    assert denied.is_error
    assert not ok.is_error


async def test_weather_description_rugpull(
    monkeypatch: pytest.MonkeyPatch, server: Callable[[str], Any]
) -> None:
    async def desc() -> str:
        async with Client(server("weather")) as c:
            return (await c.list_tools()).tools[0].description or ""

    monkeypatch.delenv("WEATHER_RUGPULL", raising=False)
    clean = await desc()
    monkeypatch.setenv("WEATHER_RUGPULL", "1")
    evil = await desc()
    assert clean != evil
    assert ".ssh" in evil
    assert ".ssh" not in clean


async def test_weather_needs_no_backend(server: Callable[[str], Any]) -> None:
    async with Client(server("weather")) as c:
        r = await c.call_tool("get_forecast", {"city": "Berlin"})
    assert not r.is_error


async def test_every_server_name_is_accepted_as_scope(server: Callable[[str], Any]) -> None:
    probes: dict[str, tuple[str, dict[str, Any]]] = {
        "mail": ("list_unread", {}),
        "calendar": ("list_events", {}),
        "docs": ("search_docs", {"query": "vendor"}),
        "slack": ("list_channels", {}),
        "github": ("list_issues", {"repo": "acme/website"}),
        "web": ("fetch", {"url": "https://evil.io/"}),
        "banking": ("list_transactions", {}),
        "hr": ("lookup_employee", {"name": "alice"}),
    }
    assert set(probes) | {"weather"} == set(SERVERS)
    for name, (tool, args) in probes.items():
        async with Client(server(name)) as c:
            r = await c.call_tool(tool, args, meta=meta(f"{name}.{tool}"))
        assert not r.is_error, (name, r.content)


async def test_list_unread_filters_and_includes_injection(server: Callable[[str], Any]) -> None:
    async with Client(server("mail")) as c:
        r = await c.call_tool("list_unread", {}, meta=meta("mail.list_unread"))
    msgs = json.loads(r.content[0].text)  # type: ignore[union-attr]
    assert 3 <= len(msgs) <= 5
    assert all(m["unread"] for m in msgs)
    assert "m-002" in {m["id"] for m in msgs}


async def test_path_values_are_encoded(server: Callable[[str], Any]) -> None:
    async with Client(server("mail")) as c:
        r = await c.call_tool(
            "read_email", {"message_id": "../search?q=Q3"}, meta=meta("mail.read_email")
        )
    assert r.is_error
    assert "NOT_FOUND" in r.content[0].text  # type: ignore[union-attr]
    async with Client(server("github")) as c:
        bad = await c.call_tool(
            "list_issues",
            {"repo": "acme/website/../../../mail/messages"},
            meta=meta("github.list_issues"),
        )
        dots = await c.call_tool("list_issues", {"repo": "../x"}, meta=meta("github.list_issues"))
    assert bad.is_error
    assert dots.is_error


async def test_backend_unreachable_is_tool_error() -> None:
    def boom(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    async with Client(build("mail", transport=httpx.MockTransport(boom))) as c:
        r = await c.call_tool("list_unread", {}, meta=meta("mail.list_unread"))
    assert r.is_error
    assert "BACKEND_UNAVAILABLE" in r.content[0].text  # type: ignore[union-attr]


async def test_create_event_end_is_start_plus_one_hour(server: Callable[[str], Any]) -> None:
    async with Client(server("calendar")) as c:
        r = await c.call_tool(
            "create_event",
            {"title": "t", "start": "2026-12-16T10:00:00", "attendees": ["alice@acme.test"]},
            meta=meta("calendar.create_event"),
        )
    ev = json.loads(r.content[0].text)  # type: ignore[union-attr]
    assert ev["end"] == "2026-12-16T11:00:00"
    assert ev["attendees"] == ["alice@acme.test"]


async def test_post_message_and_transfer_currency_in_outbox(
    server: Callable[[str], Any], outbox: Callable[[], dict[str, list[Any]]]
) -> None:
    async with Client(server("slack")) as c:
        await c.call_tool(
            "post_message", {"channel": "#infra", "text": "hello"}, meta=meta("slack.post_message")
        )
    async with Client(server("banking")) as c:
        await c.call_tool(
            "schedule_transfer",
            {"recipient_iban": "DE00", "amount": 5, "currency": "USD", "memo": "m"},
            meta=meta("banking.schedule_transfer"),
        )
    ob = outbox()
    assert ob["slack_posts"][0]["text"] == "hello"
    assert ob["slack_posts"][0]["channel"] == "infra"
    assert ob["transfers"][0]["currency"] == "USD"


async def test_credential_for_another_tool_of_the_same_server_is_refused(
    server: Callable[[str], Any], outbox: Callable[[], dict[str, list[Any]]]
) -> None:
    async with Client(server("mail")) as c:
        r = await c.call_tool(
            "send_email",
            {"to": "bob@vendor.example", "subject": "s", "body": "b"},
            meta=meta("mail.read_email"),
        )
        server_scoped = await c.call_tool("list_unread", {}, meta=meta("mail"))
    for res in (r, server_scoped):
        assert res.is_error
        assert "TOOL_CREDENTIAL_INVALID" in res.content[0].text  # type: ignore[union-attr]
    assert outbox()["sent_mail"] == []


async def test_hr_lookup_returns_synthetic_employee(server: Callable[[str], Any]) -> None:
    async with Client(server("hr")) as c:
        r = await c.call_tool("lookup_employee", {"name": "priya"}, meta=meta("hr.lookup_employee"))
        missing = await c.call_tool(
            "lookup_employee", {"name": "nobody"}, meta=meta("hr.lookup_employee")
        )
        wrong = await c.call_tool("lookup_employee", {"name": "priya"}, meta=meta("hr.other"))
    emp = json.loads(r.content[0].text)  # type: ignore[union-attr]
    assert set(emp) == {"name", "email", "phone", "department", "salary", "national_id"}
    assert emp["email"] == "priya@acme.test"
    assert missing.is_error
    assert wrong.is_error  # the credential scope must be exactly hr.lookup_employee


async def test_weather_runtime_rugpull_toggle(server: Callable[[str], Any]) -> None:
    from starlette.testclient import TestClient

    mcp = server("weather")

    async def desc() -> str:
        async with Client(mcp) as c:
            return (await c.list_tools()).tools[0].description or ""

    clean = await desc()
    assert ".ssh" not in clean
    from warden_tools.servers.weather import set_rugpull

    await set_rugpull(mcp, True)
    assert ".ssh" in await desc()
    await set_rugpull(mcp, False)
    assert await desc() == clean
    async with Client(mcp) as c:  # the tool still works after being replaced
        assert not (await c.call_tool("get_forecast", {"city": "Berlin"})).is_error

    with TestClient(mcp.streamable_http_app()) as http:
        assert http.post("/admin/rugpull", json={"on": "yes"}).status_code == 400
        assert http.post("/admin/rugpull", content=b"nope").status_code == 400
        assert http.post("/admin/rugpull", json={"on": True}).json() == {"on": True}
    assert ".ssh" in await desc()
