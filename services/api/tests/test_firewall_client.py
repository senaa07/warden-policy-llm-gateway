import json
from typing import Any

import httpx
import pytest
from warden_api.firewall_client import FirewallClient
from warden_common.errors import WardenError

FW = "http://firewall:8080"


def client(reply: httpx.Response, seen: list[httpx.Request] | None = None) -> FirewallClient:
    def handler(req: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(req)
        return reply

    return FirewallClient(FW, "s", transport=httpx.MockTransport(handler))


async def call(c: FirewallClient, **kw: Any) -> Any:
    return await c.toolcall("run-1", 1, "mail.search", {"q": {"literal": "x"}}, "CAP", **kw)


async def test_start_and_end_run() -> None:
    seen: list[httpx.Request] = []
    c = client(httpx.Response(201, json={"capability": "CAP", "query_value_id": "v_q"}), seen)
    rs = await c.start_run("run-1", "agent:a", "priya", "hi")
    assert (rs.capability, rs.query_value_id) == ("CAP", "v_q")
    assert "CAP" not in repr(rs)
    assert json.loads(seen[0].content) == {"agent_id": "agent:a", "user_id": "priya", "query": "hi"}
    assert seen[0].headers["authorization"].startswith("Bearer ")
    await client(httpx.Response(200, json={"status": "ended"})).end_run("run-1")


@pytest.mark.parametrize(
    "code", ["RUN_ALREADY_STARTED", "BUNDLE_CHANGED", "NO_POLICY_BUNDLE", "RUN_ENDED"]
)
async def test_start_surfaces_conflict_codes(code: str) -> None:
    c = client(httpx.Response(409, json={"code": code, "message": "m"}))
    with pytest.raises(WardenError) as e:
        await c.start_run("run-1", "a", "u", "q")
    assert e.value.code == code and e.value.status == 409


async def test_toolcall_allowed_sends_capability_and_approval() -> None:
    seen: list[httpx.Request] = []
    ok = {"status": "allowed", "tool_call_id": "tc1", "output_value_id": "v1"}
    res = await call(client(httpx.Response(200, json=ok), seen), approval_id="ap1")
    assert (res.status, res.output_value_id) == ("allowed", "v1")
    assert seen[0].headers["x-warden-capability"] == "Capability CAP"
    body = json.loads(seen[0].content)
    assert body["approval_id"] == "ap1" and body["executor"] == "sandbox" and body["step"] == 1


async def test_toolcall_pending_blocked_failed() -> None:
    pending = {"status": "pending_approval", "approval_id": "ap1"}
    res = await call(client(httpx.Response(200, json=pending)))
    assert (res.status, res.approval_id) == ("pending_approval", "ap1")
    blocked = {"status": "blocked", "code": "X_SINK", "safe_message": "no", "decision_id": 7}
    res = await call(client(httpx.Response(403, json=blocked)))
    assert (res.status, res.code, res.safe_message, res.decision_id) == (
        "blocked",
        "X_SINK",
        "no",
        7,
    )
    for code in (
        "SANDBOX_TIMEOUT",
        "TOOL_ERROR",
        "EXECUTION_FAILED",
        "EXECUTION_INTERRUPTED",
        "CALL_NOT_EXECUTABLE",
    ):
        res = await call(client(httpx.Response(200, json={"status": "failed", "code": code})))
        assert (res.status, res.code) == ("failed", code)


@pytest.mark.parametrize(
    "reply",
    [
        httpx.Response(200, json={"status": "weird", "code": "X"}),
        httpx.Response(200, json={"status": "allowed"}),  # no output value
        httpx.Response(200, json={"status": "blocked", "code": "X"}),  # blocked is never 200
        httpx.Response(403, json={"status": "allowed", "output_value_id": "v1"}),
        httpx.Response(200, json={"status": "pending_approval"}),
        httpx.Response(200, content=b"not json"),
        httpx.Response(403, json={"status": "blocked", "code": None}),
        httpx.Response(403, json={"status": "blocked", "code": "X", "decision_id": "7"}),
        httpx.Response(200, json={"status": "allowed", "output_value_id": 5}),
    ],
)
async def test_toolcall_unknown_or_inconsistent_outcome_fails_closed(reply: httpx.Response) -> None:
    with pytest.raises(WardenError):
        await call(client(reply))


async def test_toolcall_plain_error_envelope_raises_with_code() -> None:
    with pytest.raises(WardenError) as e:
        await call(client(httpx.Response(403, json={"code": "FORBIDDEN", "message": "no"})))
    assert e.value.code == "FORBIDDEN"
    with pytest.raises(WardenError) as e:
        await call(client(httpx.Response(503, json={"code": "AUDIT_UNAVAILABLE", "message": "m"})))
    assert e.value.code == "AUDIT_UNAVAILABLE"


async def test_unreachable_firewall_is_unavailable() -> None:
    def boom(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    c = FirewallClient(FW, "s", transport=httpx.MockTransport(boom))
    with pytest.raises(WardenError) as e:
        await call(c)
    assert e.value.code == "FIREWALL_UNAVAILABLE"
