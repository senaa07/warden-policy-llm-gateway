import json
from typing import Any

import httpx
import pytest
from warden_api.firewall_client import FirewallClient, close_clients
from warden_api.web.answer_cache import readers_allow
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


async def test_run_lifecycle(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[httpx.Request] = []
    c = client(httpx.Response(201, json={"capability": "CAP", "query_value_id": "v_q"}), seen)
    rs = await c.start_run("run-1", "agent:a", "priya", "hi")
    assert (rs.capability, rs.query_value_id) == ("CAP", "v_q")
    assert "CAP" not in repr(rs)
    assert json.loads(seen[0].content) == {"agent_id": "agent:a", "user_id": "priya", "query": "hi"}
    assert seen[0].headers["authorization"].startswith("Bearer ")
    assert "traceparent" not in seen[0].headers  # no active trace: nothing to join
    tp = "00-" + "ab" * 16 + "-" + "cd" * 8 + "-01"
    monkeypatch.setattr(
        "warden_api.firewall_client.traceparent_headers", lambda: {"traceparent": tp}
    )
    await client(httpx.Response(200, json={"status": "ended"}), seen).end_run(
        "run-1"
    )  # in a run the firewall's spans join its trace
    assert seen[-1].headers["traceparent"] == tp
    await client(httpx.Response(200, json={"status": "ended"})).end_run("run-1")
    for code in ("RUN_ALREADY_STARTED", "BUNDLE_CHANGED", "NO_POLICY_BUNDLE", "RUN_ENDED"):
        c = client(httpx.Response(409, json={"code": code, "message": "m"}))
        with pytest.raises(WardenError) as e:
            await c.start_run("run-1", "a", "u", "q")
        assert e.value.code == code and e.value.status == 409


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
    ids=[
        "unknown_status",
        "allowed_no_output",
        "blocked_200",
        "403_allowed",
        "pending_no_id",
        "not_json",
        "blocked_null_code",
        "decision_id_str",
        "output_id_int",
    ],
)
async def test_unknown_or_inconsistent_outcome_fails_closed(reply: httpx.Response) -> None:
    with pytest.raises(WardenError):
        await call(client(reply))


async def test_toolcall_outcomes() -> None:
    seen: list[httpx.Request] = []
    ok = {"status": "allowed", "tool_call_id": "tc1", "output_value_id": "v1"}
    res = await call(client(httpx.Response(200, json=ok), seen), approval_id="ap1")
    assert (res.status, res.output_value_id) == ("allowed", "v1")
    assert seen[0].headers["x-warden-capability"] == "Capability CAP"
    body = json.loads(seen[0].content)
    assert body["approval_id"] == "ap1" and body["executor"] == "sandbox" and body["step"] == 1

    pending = {"status": "pending_approval", "approval_id": "ap1", "kind": "user_confirm"}
    res = await call(client(httpx.Response(200, json=pending)))
    assert (res.status, res.approval_id, res.kind) == ("pending_approval", "ap1", "user_confirm")
    with pytest.raises(WardenError):  # who decides it must be known
        await call(client(httpx.Response(200, json={**pending, "kind": "robot"})))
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

    for status, err in ((403, "FORBIDDEN"), (503, "AUDIT_UNAVAILABLE")):  # plain error envelope
        with pytest.raises(WardenError) as e:
            await call(client(httpx.Response(status, json={"code": err, "message": "m"})))
        assert e.value.code == err

    # only a connection that was never made proves that nothing was sent
    for exc, reason in [
        (httpx.ConnectError, "FIREWALL_UNAVAILABLE"),
        (httpx.ConnectTimeout, "FIREWALL_UNAVAILABLE"),
        (httpx.ReadTimeout, "FIREWALL_REPLY_LOST"),
        (httpx.WriteError, "FIREWALL_REPLY_LOST"),
        (httpx.RemoteProtocolError, "FIREWALL_REPLY_LOST"),
    ]:

        def boom(_: httpx.Request, exc: type[httpx.TransportError] = exc) -> httpx.Response:
            raise exc("down")

        with pytest.raises(WardenError) as e:
            await call(FirewallClient(FW, "s", transport=httpx.MockTransport(boom)))
        assert e.value.code == reason


def test_readers_allow_needs_every_clause() -> None:
    both = ["&group:finance|priya", "&group:hr"]
    assert readers_allow(both, "priya", ["group:hr"])
    assert readers_allow(both, "sam", ["group:finance", "group:hr"])
    assert not readers_allow(both, "sam", ["group:finance"])
    assert not readers_allow(both, "sam", ["group:hr"])
    assert readers_allow(["public"], "sam", []) and not readers_allow([], "sam", ["group:hr"])
    for bad in (["&group:hr", "sam"], ["&group:hr", "&"], ["&public"], ["a|b"], [""]):
        assert not readers_allow(bad, "sam", ["group:hr", "a", "b"]), bad


async def test_one_client_is_reused_and_keeps_no_cookie(monkeypatch: pytest.MonkeyPatch) -> None:
    built: list[httpx.AsyncClient] = []
    real = httpx.AsyncClient.__init__

    def init(self: httpx.AsyncClient, *a: Any, **kw: Any) -> None:
        built.append(self)
        real(self, *a, **kw)

    monkeypatch.setattr(httpx.AsyncClient, "__init__", init)
    seen: list[httpx.Request] = []
    c = client(
        httpx.Response(200, json={"status": "ended"}, headers={"Set-Cookie": "s=1; Path=/"}), seen
    )
    await c.end_run("run-1")
    await c.end_run("run-2")
    assert len(built) == 1 and "cookie" not in seen[1].headers
    await close_clients()
    assert built[0].is_closed
