import asyncio
import base64
import json
import logging

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from warden_notifier.main import Config, make_send, run
from warden_tools import creds

NOTICE = {
    "approval_id": "ap_1",
    "tool": "mail.send",
    "requester": "priya",
    "risk_tier": "high",
    "inbox_path": "/approvals/ap_1",
}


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


async def drive(cfg: Config, items: list[object], handler: httpx.MockTransport) -> None:
    stop = asyncio.Event()
    async with httpx.AsyncClient(transport=handler) as c:
        await run(FakeRedis(items, stop), make_send(cfg, c), stop, pop_timeout_s=0, pause_s=0)


async def test_fake_slack_webhook_and_failures(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    seed = Ed25519PrivateKey.generate().private_bytes_raw()
    monkeypatch.setenv("TOOLS_DEV_SIGNING_KEY", base64.b64encode(seed).decode())
    seen: list[httpx.Request] = []

    # fake Slack: the notice becomes one post to the approvals channel, signed for scope slack
    def ok(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(201, json={"status": "posted"})

    cfg = Config("redis://x", "http://slack.acme.test")
    await drive(cfg, [NOTICE], httpx.MockTransport(ok))
    assert [str(r.url) for r in seen] == [
        "http://slack.acme.test/v1/slack/channels/approvals/messages"
    ]
    assert creds.scope_of(seen[0].headers["authorization"].split()[1]) == "slack"
    assert (
        "mail.send" in json.loads(seen[0].content)["text"]
        and "/approvals/ap_1" in seen[0].content.decode()
    )

    # webhook mode: the configured URL gets {"text"}, no credential
    seen.clear()
    hook = "https://hooks.slack.com/services/T/B/SECRET"
    await drive(Config("redis://x", webhook_url=hook), [NOTICE], httpx.MockTransport(ok))
    assert [str(r.url) for r in seen] == [hook] and "authorization" not in seen[0].headers

    # a 500 is retried up to 3 times, logged without the URL, and the loop goes on to the next item
    seen.clear()
    calls: list[str] = []

    def flaky(req: httpx.Request) -> httpx.Response:
        calls.append(json.loads(req.content)["text"])
        return httpx.Response(500)

    extra = {**NOTICE, "tool": "bank.transfer", "approval_id": "ap_2"}
    with caplog.at_level(logging.INFO):
        await drive(
            Config("redis://x", webhook_url=hook),
            [NOTICE, "not json", {**NOTICE, "args": "x"}, extra],
            httpx.MockTransport(flaky),
        )
    assert len(calls) == 6  # two valid notices x 3 attempts; the malformed ones were dropped
    assert "SECRET" not in caplog.text and "HTTPStatusError" in caplog.text
