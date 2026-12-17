import asyncio
import base64
import json
import logging

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from warden_notifier.main import Config, make_send, run, setup_logging

NOTICE = {
    "approval_id": "ap_1",
    "tool": "mail.send",
    "requester": "priya",
    "risk_tier": "high",
    "inbox_path": "/approvals/ap_1",
}
KEY = Ed25519PrivateKey.generate()


class FakeRedis:
    def __init__(self, items: list[object], stop: asyncio.Event) -> None:
        self.items, self.stop = list(items), stop

    async def blpop(self, key: str, timeout: int) -> tuple[str, str] | None:
        assert key == "warden:notify"
        if not self.items:
            self.stop.set()
            return None
        v = self.items.pop(0)
        return (key, v if isinstance(v, str) else json.dumps(v))


async def drive(items: list[object], transport: httpx.MockTransport) -> None:
    cfg = Config(
        "redis://x",
        signing_key=base64.b64encode(KEY.private_bytes_raw()).decode(),
        webhook_configured=True,  # real Slack is not wired: the fake Slack is still the target
    )
    stop = asyncio.Event()
    async with httpx.AsyncClient(transport=transport) as c:
        await run(FakeRedis(items, stop), make_send(cfg, c), stop, pop_timeout_s=0, pause_s=0)


async def test_fake_slack_validation_and_failures(caplog: pytest.LogCaptureFixture) -> None:
    setup_logging()  # as the entrypoint does: httpx's request log (URLs) must stay quiet
    seen: list[httpx.Request] = []

    def ok(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(201, json={"status": "posted"})

    await drive([NOTICE], httpx.MockTransport(ok))
    assert [str(r.url) for r in seen] == [
        "http://slack.acme.test:8100/v1/slack/channels/approvals/messages"
    ]
    claims = jwt.decode(
        seen[0].headers["authorization"].split()[1],
        KEY.public_key(),
        algorithms=["EdDSA"],
    )
    assert claims["scope"] == "slack" and claims["sub"] == "warden-notifier@acme.test"
    text = json.loads(seen[0].content)["text"]
    assert "mail.send" in text and "/approvals/ap_1" in text

    # invalid items are dropped without a post (and without logging the payload); a 500 is retried
    # 3 times, logged by class, and the loop goes on
    calls: list[str] = []

    def flaky(req: httpx.Request) -> httpx.Response:
        calls.append(json.loads(req.content)["text"])
        return httpx.Response(500)

    bad = [
        "not json",
        {**NOTICE, "args": "x"},  # extra key
        {**NOTICE, "inbox_path": "/approvals/other"},  # not this approval's path
        {**NOTICE, "risk_tier": "<!channel>"},
        {**NOTICE, "requester": "p" * 65},
        {**NOTICE, "tool": "mail.send <http://evil>"},
        {**NOTICE, "approval_id": "ap_1" + "x" * 80, "inbox_path": "/approvals/ap_1" + "x" * 80},
    ]
    other = {
        **NOTICE,
        "tool": "bank.transfer",
        "approval_id": "ap_2",
        "inbox_path": "/approvals/ap_2",
    }
    with caplog.at_level(logging.INFO):
        await drive([NOTICE, *bad, other], httpx.MockTransport(flaky))
    assert len(calls) == 6  # two valid notices x 3 attempts
    assert "HTTPStatusError" in caplog.text and "evil" not in caplog.text
    assert "HTTP Request" not in caplog.text and "slack.acme.test" not in caplog.text
