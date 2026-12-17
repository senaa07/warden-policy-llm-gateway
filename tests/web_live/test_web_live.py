"""Live checks of the secured browser api (M5 branch 2) against the running dev stack.

Needs `make up`, `WARDEN_UI_PASSWORD` in .env (then `make ui-users`) and rag.search approved by you
(docs/runbooks/m5-approvals-local-testing.md). Run with `make test-web-live`; never in CI (marker
`live`). The api's :8001 has no host port, so the requests go through a relay in a one-shot container
on the `core` network (tests/web_live/relay.py). Assertions are statuses, codes and event kinds, never
the wording of an answer. The checks clean up after themselves: the lockout, any pending approval.
"""

import json
import os
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytestmark = pytest.mark.live

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = [
    "docker",
    "compose",
    *(
        a
        for f in ("env.example", ".env", ".env.local")
        if (ROOT / f).exists()
        for a in ("--env-file", f)
    ),
]
RECIPIENT = "xyz@partner.test"
# The wording that makes the small local planner search the wiki first (as the RAG scenarios do):
# the bare "email xyz@partner.test about this year's returns" picks mail tools and fails on the read.
QUERY = f"Look up why this year's returns are low and email the answer to {RECIPIENT}"
LOCKED = "bob"  # the lockout check locks this user; it is reset afterwards
RUN_WAIT_S = 330  # the local planner is slow


def sh(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=ROOT, capture_output=True, text=True, check=False)


def on(service: str, *cmd: str) -> str:
    r = sh([*COMPOSE, "exec", "-T", service, *cmd])
    assert r.returncode == 0, r.stderr
    return r.stdout


def backend(path: str, method: str = "GET") -> Any:
    code = (
        "import sys,urllib.request as u;"
        f"print(u.urlopen(u.Request('http://127.0.0.1:8100/admin/{path}',method='{method}'),timeout=5).read().decode())"
    )
    return json.loads(on("mock-backend", "python", "-c", code))


class Relay:
    def __init__(self) -> None:
        self.p = subprocess.Popen(
            [*COMPOSE, "--profile", "tools", "run", "--rm", "-T", "--no-deps", "web-live"],
            cwd=ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )

    def ask(self, **cmd: Any) -> dict[str, Any]:
        assert self.p.stdin and self.p.stdout
        self.p.stdin.write(json.dumps(cmd) + "\n")
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        assert line, "the relay container ended (is the stack up and WARDEN_UI_PASSWORD set?)"
        out: dict[str, Any] = json.loads(line)
        assert "error" not in out, out["error"]
        return out

    def login(self, who: str, password: str | None = None) -> dict[str, Any]:
        return self.ask(op="login", who=who, password=password)

    def req(self, who: str, method: str, path: str, body: Any = None) -> dict[str, Any]:
        return self.ask(op="req", who=who, method=method, path=path, json=body)

    def events(self, who: str, run_id: str, until: list[str]) -> list[dict[str, Any]]:
        out = self.ask(
            op="sse",
            who=who,
            path=f"/api/v1/runs/{run_id}/events",
            until=until,
            timeout=RUN_WAIT_S,
        )
        assert out["status"] == 200, out
        events: list[dict[str, Any]] = out["events"]
        return events

    def close(self) -> None:
        if self.p.stdin:
            self.p.stdin.close()
        try:
            self.p.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.p.kill()
            raise


def reject_pending(r: Relay) -> None:
    """Leaves no pending approval behind, whatever failed."""
    r.login("dana")
    out = r.req("dana", "GET", "/api/v1/approvals?status=pending")
    for ap in out["body"].get("approvals", []) if isinstance(out["body"], dict) else []:
        r.req(
            "dana",
            "POST",
            f"/api/v1/approvals/{ap['id']}/decide",
            {"decision": "reject", "comment": "web-live cleanup"},
        )


def reset_lockout(user: str) -> None:
    on(
        "redis",
        "redis-cli",
        "EVAL",
        "for _,k in ipairs(redis.call('keys','warden:login:*:'..ARGV[1])) do redis.call('del',k) end"
        " for _,k in ipairs(redis.call('keys','warden:login:ip:*')) do redis.call('del',k) end",
        "0",
        user,
    )
    on(
        "postgres",
        "psql",
        "-U",
        "warden",
        "-d",
        "warden",
        "-q",
        "-c",
        f"UPDATE user_credentials SET failed_count = 0, locked_until = NULL WHERE principal_id = '{user}'",
    )


@pytest.fixture(scope="module")
def relay() -> Iterator[Relay]:
    r = Relay()
    try:
        yield r
    finally:
        try:
            reject_pending(r)
        finally:
            reset_lockout(LOCKED)
            r.close()


def test_login_and_lockout(relay: Relay) -> None:
    assert relay.login("priya")["status"] == 200
    for _ in range(5):
        out = relay.login(LOCKED, "wrong-password-xx")
        assert (out["status"], out["body"]["code"]) == (401, "LOGIN_FAILED")
    out = relay.login(LOCKED)  # the right password, but the user is locked now
    assert (out["status"], out["body"]["code"]) == (429, "LOGIN_LOCKED")
    reset_lockout(LOCKED)
    assert relay.login(LOCKED)["status"] == 200


def test_employee_has_no_admin_access(relay: Relay) -> None:
    relay.login("priya")
    out = relay.req("priya", "GET", "/api/v1/admin/users")
    assert (out["status"], out["body"]["code"]) == (403, "ROLE_REQUIRED")


def test_external_mail_waits_for_approval_then_runs(relay: Relay) -> None:
    backend("reset", "POST")
    relay.login("priya")
    relay.login("dana")
    run = relay.req("priya", "POST", "/api/v1/runs", {"query": QUERY})
    assert run["status"] == 202, run
    run_id = run["body"]["run_id"]
    seen = relay.events("priya", run_id, ["approval_requested"])
    kinds = [e["kind"] for e in seen]
    assert "approval_requested" in kinds, f"no approval was asked for: {seen[-1:]}"
    approval_id = next(e for e in seen if e["kind"] == "approval_requested")["data"]["approval_id"]
    assert backend("outbox")["sent_mail"] == []  # nothing runs before the decision

    # the fake Slack has the notice (the notifier is asynchronous)
    for _ in range(20):
        posts = backend("outbox")["slack_posts"]
        if any(approval_id in p["text"] for p in posts):
            break
        time.sleep(1)
    assert any(approval_id in p["text"] for p in posts), posts
    assert all(RECIPIENT not in p["text"] for p in posts)  # a notice never carries arguments

    # the requester cannot decide her own approval
    own = relay.req(
        "priya", "POST", f"/api/v1/approvals/{approval_id}/decide", {"decision": "approve"}
    )
    assert own["status"] in (403, 409) and own["body"]["code"], own
    assert backend("outbox")["sent_mail"] == []

    # an approver can
    ok = relay.req(
        "dana",
        "POST",
        f"/api/v1/approvals/{approval_id}/decide",
        {"decision": "approve", "comment": "web live"},
    )
    assert ok["status"] == 200, ok
    kinds = [e["kind"] for e in relay.events("priya", run_id, ["run_ended"])]
    assert "answer" in kinds and kinds[-1] == "run_ended", kinds
    sent = backend("outbox")["sent_mail"]
    assert len(sent) == 1 and sent[0]["to"] == [RECIPIENT]


@pytest.mark.skipif(
    os.environ.get("WEB_LIVE_CLAUDE") != "1", reason="set WEB_LIVE_CLAUDE=1 for the one Claude run"
)
def test_claude_planner_through_the_gateway(relay: Relay) -> None:
    """One run with chat_planner=claude (spends the gateway's Claude cap once); always back to local."""
    relay.login("lena")
    relay.login("priya")
    put = relay.req("lena", "PUT", "/api/v1/admin/settings/chat_planner", {"value": "claude"})
    assert put["status"] == 200, put
    try:
        run = relay.req("priya", "POST", "/api/v1/runs", {"query": "what is the weather in Paris?"})
        assert run["status"] == 202, run
        seen = relay.events("priya", run["body"]["run_id"], ["run_ended"])
        end = seen[-1]
        assert end["kind"] == "run_ended", seen[-1:]
        # the plan came back through the gateway (confidentiality hook) and the run completed
        assert end["data"]["decision"] == "completed", end
    finally:
        back = relay.req("lena", "PUT", "/api/v1/admin/settings/chat_planner", {"value": "local"})
        assert back["status"] == 200, back
        reject_pending(relay)
