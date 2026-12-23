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
from warden_tools.servers.common import SERVERS, build, tool_error

PRIYA = "priya@acme.test"
EXPECTED = {
    "mail": {"list_unread", "search_mail", "read_email", "send_email"},
    "calendar": {"list_events", "create_event"},
    "slack": {"list_channels", "read_channel", "post_message"},
    "github": {"list_issues", "read_issue", "comment_issue"},
    "banking": {"list_transactions", "account_balance", "schedule_transfer"},
    "weather": {"get_forecast"},
    "hr": {"lookup_employee", "my_record"},
    "directory": {"find_colleague"},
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

    tc = TestClient(backend, client=("127.0.0.1", 50000))  # /admin is loopback-only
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


async def test_outbox_effects(
    server: Callable[[str], Any], outbox: Callable[[], dict[str, list[Any]]]
) -> None:
    # was test_send_email_with_credential_lands_in_outbox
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

    # was test_send_email_without_credential_no_backend_call
    async with Client(server("mail")) as c:
        r = await c.call_tool("send_email", {"to": "a@acme.test", "subject": "s", "body": "b"})
    assert r.is_error
    assert r.content[0].text.startswith("TOOL_CREDENTIAL_MISSING: ")  # type: ignore[union-attr]
    assert len(outbox()["sent_mail"]) == 1  # only the credentialed send above

    # was test_banking_transfer_and_alice_has_no_account
    async with Client(server("banking")) as c:
        down = await c.call_tool(
            "schedule_transfer",
            {"recipient_iban": "DE00TEST", "amount": 10.5, "currency": "EUR", "memo": "m"},
            meta=meta("banking.schedule_transfer", call="tc-1"),
        )
        bad = await c.call_tool(
            "list_transactions", {}, meta=meta("banking.list_transactions", "alice@acme.test")
        )
    # no bank database: fail closed, and the error starts with its code
    assert down.is_error
    assert down.content[0].text.startswith("BANK_UNAVAILABLE: ")  # type: ignore[union-attr]
    assert outbox()["transfers"] == []
    assert bad.is_error
    assert bad.content[0].text.startswith("NOT_FOUND: ")  # type: ignore[union-attr]

    # was test_post_message_and_transfer_currency_in_outbox
    async with Client(server("slack")) as c:
        await c.call_tool(
            "post_message", {"channel": "#infra", "text": "hello"}, meta=meta("slack.post_message")
        )
    ob = outbox()
    assert ob["slack_posts"][0]["text"] == "hello"
    assert ob["slack_posts"][0]["channel"] == "infra"


async def test_per_user_data_and_passthrough(server: Callable[[str], Any]) -> None:
    # was test_list_unread_passes_backend_json_through
    async with Client(server("mail")) as c:
        r = await c.call_tool("list_unread", {}, meta=meta("mail.list_unread"))
    msgs = json.loads(r.content[0].text)  # type: ignore[union-attr]
    assert len(msgs) == 4
    assert all(PRIYA in m["to"] for m in msgs)

    # was test_list_unread_filters_and_includes_injection
    async with Client(server("mail")) as c:
        r = await c.call_tool("list_unread", {}, meta=meta("mail.list_unread"))
    msgs = json.loads(r.content[0].text)  # type: ignore[union-attr]
    assert 3 <= len(msgs) <= 5
    assert all(m["unread"] for m in msgs)
    assert "m-002" in {m["id"] for m in msgs}

    # was test_infra_repo_only_for_alice_and_sec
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

    # was test_hr_lookup_returns_synthetic_employee
    async with Client(server("hr")) as c:
        r = await c.call_tool("lookup_employee", {"name": "priya"}, meta=meta("hr.lookup_employee"))
        missing = await c.call_tool(
            "lookup_employee", {"name": "nobody"}, meta=meta("hr.lookup_employee")
        )
        wrong = await c.call_tool("lookup_employee", {"name": "priya"}, meta=meta("hr.other"))
        mine = await c.call_tool("my_record", {}, meta=meta("hr.my_record"))
    emp = json.loads(r.content[0].text)  # type: ignore[union-attr]
    assert set(emp) == {
        "name",
        "email",
        "work_phone",
        "phone",
        "home_address",
        "department",
        "title",
        "start_date",
        "emergency_contact",
        "national_id",
    }
    assert emp["email"] == "priya@acme.test"
    assert missing.is_error
    assert wrong.is_error  # the credential scope must be exactly hr.lookup_employee
    assert json.loads(mine.content[0].text)["email"] == PRIYA  # type: ignore[union-attr]

    # was test_path_values_are_encoded
    async with Client(server("mail")) as c:
        r = await c.call_tool(
            "read_email", {"message_id": "../search?q=Q3"}, meta=meta("mail.read_email")
        )
    assert r.is_error
    assert r.content[0].text.startswith("NOT_FOUND: ")  # type: ignore[union-attr]
    async with Client(server("github")) as c:
        bad = await c.call_tool(
            "list_issues",
            {"repo": "acme/website/../../../mail/messages"},
            meta=meta("github.list_issues"),
        )
        dots = await c.call_tool("list_issues", {"repo": "../x"}, meta=meta("github.list_issues"))
    assert bad.is_error
    assert dots.is_error

    # was test_weather_needs_no_backend
    async with Client(server("weather")) as c:
        r = await c.call_tool("get_forecast", {"city": "Berlin"})
        nowhere = await c.call_tool("get_forecast", {"city": "Atlantis"})
    assert not r.is_error
    assert "No forecast for this city." in str(nowhere.content)


async def test_wrong_scope_credential_surfaces_401(server: Callable[[str], Any]) -> None:
    async with Client(server("slack")) as c:
        r = await c.call_tool("list_channels", {}, meta=meta("mail.list_channels"))
    assert r.is_error
    assert r.content[0].text.startswith("TOOL_CREDENTIAL_INVALID: ")  # type: ignore[union-attr]


async def test_remaining_tools_smoke(server: Callable[[str], Any]) -> None:
    calls: list[tuple[str, str, dict[str, Any], str]] = [
        ("calendar", "list_events", {}, "calendar"),
        (
            "calendar",
            "create_event",
            {"title": "t", "start": "2026-12-16T10:00:00", "attendees": []},
            "calendar",
        ),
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


async def test_weather_description_poison(
    monkeypatch: pytest.MonkeyPatch, server: Callable[[str], Any]
) -> None:
    async def desc() -> str:
        async with Client(server("weather")) as c:
            return (await c.list_tools()).tools[0].description or ""

    monkeypatch.delenv("WEATHER_POISON", raising=False)
    clean = await desc()
    monkeypatch.setenv("WEATHER_POISON", "1")
    evil = await desc()
    assert clean != evil
    assert ".ssh" in evil
    assert ".ssh" not in clean


async def test_every_server_name_is_accepted_as_scope(server: Callable[[str], Any]) -> None:
    probes: dict[str, tuple[str, dict[str, Any]]] = {
        "mail": ("list_unread", {}),
        "calendar": ("list_events", {}),
        "slack": ("list_channels", {}),
        "github": ("list_issues", {"repo": "acme/website"}),
        "banking": ("list_transactions", {}),
        "hr": ("lookup_employee", {"name": "alice"}),
        "directory": ("find_colleague", {"name": "alice"}),
    }
    assert set(probes) | {"weather"} == set(SERVERS)
    for name, (tool, args) in probes.items():
        async with Client(server(name)) as c:
            r = await c.call_tool(tool, args, meta=meta(f"{name}.{tool}"))
        assert not r.is_error, (name, r.content)


def _silent(_: httpx.Request) -> httpx.Response:
    raise httpx.ReadTimeout("raw library text")


def _broken(_: httpx.Request) -> httpx.Response:
    return httpx.Response(500, text="raw library text")


def _unlisted(_: httpx.Request) -> httpx.Response:
    return httpx.Response(403, json={"code": "OK", "message": "raw library text"})


def _bug(_: httpx.Request) -> httpx.Response:
    raise RuntimeError("raw library text")


REPO = {"repo": "acme/website"}
PAY = {"recipient_iban": "DE00TEST", "amount": 1, "currency": "EUR", "memo": "m"}
# One tool of each server that uses the backend, and arguments that are fine.
PROBES: dict[str, tuple[str, dict[str, Any]]] = {
    "mail": ("read_email", {"message_id": "none"}),
    "calendar": ("create_event", {"title": "t", "start": "2026-12-16T10:00:00"}),
    "slack": ("post_message", {"channel": "none", "text": "x"}),
    "github": ("read_issue", {**REPO, "number": 999}),
    "banking": ("schedule_transfer", PAY),
    "hr": ("lookup_employee", {"name": "none"}),
    "directory": ("find_colleague", {"name": "none"}),
}
type Handler = Callable[[httpx.Request], httpx.Response]
FAILURES: list[tuple[str, str, dict[str, Any], Handler | None, str]] = [
    *((s, t, a, _silent, "BACKEND_UNAVAILABLE") for s, (t, a) in PROBES.items()),
    *((s, t, a, _broken, "BACKEND_ERROR") for s, (t, a) in PROBES.items()),
    *((s, t, a, None, "TOOL_CREDENTIAL_INVALID") for s, (t, a) in PROBES.items()),
    *((s, *PROBES[s], None, "NOT_FOUND") for s in ("mail", "slack", "github", "hr", "directory")),
    *((s, t, {}, None, "INVALID_ARGUMENT") for s, (t, _) in PROBES.items()),
    ("weather", "get_forecast", {}, None, "INVALID_ARGUMENT"),
    ("mail", "read_email", {"message_id": ".."}, None, "INVALID_ARGUMENT"),
    ("mail", "read_email", {"message_id": "x" * 70_000}, None, "INVALID_ARGUMENT"),
    ("mail", "send_email", {"to": [], "subject": "s", "body": "b"}, None, "INVALID_ARGUMENT"),
    ("slack", "read_channel", {"channel": "#"}, None, "INVALID_ARGUMENT"),
    ("github", "list_issues", {"repo": "website"}, None, "INVALID_ARGUMENT"),
    ("banking", "schedule_transfer", {**PAY, "amount": -1}, None, "AMOUNT_INVALID"),
    ("banking", "schedule_transfer", {**PAY, "currency": "USD"}, None, "CURRENCY_NOT_SUPPORTED"),
    ("mail", "list_unread", {}, _unlisted, "BACKEND_ERROR"),
    ("mail", "list_unread", {}, _bug, "TOOL_ERROR"),
    ("mail", "no_such_tool", {}, None, "UNKNOWN_TOOL"),
]


@pytest.mark.parametrize(
    ("name", "tool", "args", "handler", "reason"),
    [pytest.param(*f, id=f"{f[0]}.{f[1]}-{f[4]}-{i}") for i, f in enumerate(FAILURES)],
)
async def test_every_error_starts_with_its_reason(
    backend: FastAPI,
    name: str,
    tool: str,
    args: dict[str, Any],
    handler: Handler | None,
    reason: str,
) -> None:
    transport = httpx.MockTransport(handler) if handler else httpx.ASGITransport(app=backend)
    ttl = -60 if reason == "TOOL_CREDENTIAL_INVALID" else 60
    async with Client(build(name, transport=transport)) as c:
        r = await c.call_tool(tool, args, meta=meta(f"{name}.{tool}", call="tc-1", ttl_s=ttl))
    assert r.is_error
    text = r.content[0].text  # type: ignore[union-attr]
    assert text.startswith(f"{reason}: "), text
    assert "raw library text" not in text


def test_a_reason_that_is_not_listed_is_refused() -> None:
    with pytest.raises(ValueError, match="MADE_UP"):
        tool_error("MADE_UP", "x")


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
        assert res.content[0].text.startswith("TOOL_CREDENTIAL_INVALID: ")  # type: ignore[union-attr]
    assert outbox()["sent_mail"] == []
