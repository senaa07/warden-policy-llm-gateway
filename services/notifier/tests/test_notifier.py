import asyncio
import base64
import json
import logging
import os
from collections.abc import AsyncIterator
from typing import Any, cast

import httpx
import jwt
import pytest
import redis.asyncio as aioredis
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


pytestmark = pytest.mark.integration  # every test here needs a real Redis
REDIS_URL = os.environ.get("WARDEN_TEST_REDIS_URL", "redis://localhost:6379/15")
MINE = ("warden:notices", "warden:notices:dead", "warden:notify")  # only these keys, by name


@pytest.fixture
async def redis() -> AsyncIterator[aioredis.Redis]:
    r = aioredis.from_url(REDIS_URL)
    await r.delete(*MINE)
    yield r
    await r.delete(*MINE)
    await r.aclose()


async def drive(
    redis: aioredis.Redis,
    items: list[object],
    transport: httpx.MockTransport,
    wait_s: float = 1.5,
    old: list[object] | None = None,
) -> None:
    """Notices in the stream (as the api writes them), the notifier running until they are gone."""
    for v in items:
        await redis.xadd("warden:notices", {"notice": v if isinstance(v, str) else json.dumps(v)})
    for v in old or []:
        await redis.rpush("warden:notify", v if isinstance(v, str) else json.dumps(v))
    cfg = Config(
        "redis://x",
        signing_key=base64.b64encode(KEY.private_bytes_raw()).decode(),
        webhook_configured=True,  # real Slack is not wired: the fake Slack is still the target
    )
    stop = asyncio.Event()
    async with httpx.AsyncClient(transport=transport) as c:
        task = asyncio.create_task(
            run(redis, make_send(cfg, c), stop, pop_timeout_s=0, pause_s=0, stale_ms=0)
        )
        await asyncio.sleep(wait_s)
        stop.set()
        await task


async def test_fake_slack_validation_and_failures(
    caplog: pytest.LogCaptureFixture, redis: aioredis.Redis
) -> None:
    setup_logging()  # as the entrypoint does: httpx's request log (URLs) must stay quiet
    seen: list[httpx.Request] = []

    def ok(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(201, json={"status": "posted"})

    await drive(redis, [NOTICE], httpx.MockTransport(ok))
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
        await drive(redis, [NOTICE, *bad, other], httpx.MockTransport(flaky))
    assert len(calls) == 6  # two valid notices x 3 deliveries
    assert await redis.xlen("warden:notices") == 0  # invalid ones dropped, failed ones dead
    dead = cast(list[Any], await redis.xrange("warden:notices:dead"))
    assert len(dead) == 2 and all(set(f) == {b"id", b"code"} for _, f in dead)  # no content
    assert "HTTPStatusError" in caplog.text and "evil" not in caplog.text
    assert "HTTP Request" not in caplog.text and "slack.acme.test" not in caplog.text


async def test_a_notice_is_never_lost(redis: aioredis.Redis) -> None:
    posted: list[str] = []

    def ok(req: httpx.Request) -> httpx.Response:
        posted.append(json.loads(req.content)["text"])
        return httpx.Response(201)

    # taken by a consumer that died before the post: another one takes it over
    await redis.xgroup_create("warden:notices", "notifier", id="0", mkstream=True)
    await redis.xadd("warden:notices", {"notice": json.dumps(NOTICE)})
    await redis.xreadgroup("notifier", "dead-consumer", {"warden:notices": ">"}, count=1)
    # and an item still in the old list moves over, then the old key is gone
    old = {**NOTICE, "approval_id": "ap_9", "inbox_path": "/approvals/ap_9"}
    await drive(redis, [], httpx.MockTransport(ok), old=[old])
    assert sorted("ap_1" in t or "ap_9" in t for t in posted) == [True, True]
    assert any("/approvals/ap_1" in t for t in posted) and any(
        "/approvals/ap_9" in t for t in posted
    )
    assert await redis.exists("warden:notify") == 0
    assert await redis.xlen("warden:notices") == 0 and await redis.xlen("warden:notices:dead") == 0
