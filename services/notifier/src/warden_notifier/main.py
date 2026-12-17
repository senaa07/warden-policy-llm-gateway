"""The Slack approval notifier: BLPOP `warden:notify`, post one line per notice.

Default target is the fake Slack (the mock backend, channel `approvals`, through `slack.acme.test`).
With WARDEN_SLACK_WEBHOOK_URL set it posts to that URL instead. A notice carries exactly five ids
and labels (see warden_api.web.notices); anything else is dropped, so a malformed or widened item
can never put content into a message. A failed post is retried at most 3 times, then logged (the
class only; the webhook URL is a secret) and the loop goes on: a notice is never worth a stall.
"""

import asyncio
import json
import logging
import os
import signal
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import httpx
import redis.asyncio as aioredis
from warden_tools.creds import mint

log = logging.getLogger("warden_notifier")

QUEUE = "warden:notify"
KEYS = frozenset({"approval_id", "tool", "requester", "risk_tier", "inbox_path"})
CHANNEL = "approvals"
SENDER = "warden-notifier@acme.test"
ATTEMPTS = 3
POP_TIMEOUT_S = 5


@dataclass(frozen=True)
class Config:
    redis_url: str
    slack_url: str = "http://slack.acme.test"
    webhook_url: str = ""


def config_from_env(env: dict[str, str] | None = None) -> Config:
    e = os.environ if env is None else env
    return Config(
        redis_url=e["REDIS_URL"],
        slack_url=e.get("WARDEN_FAKE_SLACK_URL", "http://slack.acme.test").rstrip("/"),
        webhook_url=e.get("WARDEN_SLACK_WEBHOOK_URL", ""),
    )


def text_of(notice: dict[str, Any]) -> str | None:
    """The message, or None when the item is not exactly the five-key notice of strings."""
    if set(notice) != KEYS or not all(isinstance(v, str) for v in notice.values()):
        return None
    return (
        f"Approval needed: {notice['tool']} (risk {notice['risk_tier']}) requested by "
        f"{notice['requester']}. Review: {notice['inbox_path']} (id {notice['approval_id']})"
    )


Send = Callable[[str], Awaitable[None]]


def make_send(cfg: Config, client: httpx.AsyncClient) -> Send:
    async def send(text: str) -> None:
        if cfg.webhook_url:
            r = await client.post(cfg.webhook_url, json={"text": text})
        else:
            token = mint(SENDER, "slack", ttl_s=60)
            r = await client.post(
                f"{cfg.slack_url}/v1/slack/channels/{CHANNEL}/messages",
                json={"text": text},
                headers={"Authorization": f"Bearer {token}"},
            )
        r.raise_for_status()

    return send


async def deliver(send: Send, text: str, attempts: int = ATTEMPTS, pause_s: float = 1.0) -> bool:
    """True when posted. At most `attempts` tries; never raises."""
    for n in range(attempts):
        try:
            await send(text)
            return True
        except Exception as e:  # noqa: BLE001 - only the class is logged
            log.warning(
                "approval notice attempt %d/%d failed: %s", n + 1, attempts, type(e).__name__
            )
            if n + 1 < attempts:
                await asyncio.sleep(pause_s)
    return False


async def run(
    redis: Any,
    send: Send,
    stop: asyncio.Event,
    pop_timeout_s: int = POP_TIMEOUT_S,
    pause_s: float = 1.0,
) -> None:
    while not stop.is_set():
        try:
            item = await redis.blpop(QUEUE, timeout=pop_timeout_s)
        except Exception as e:  # noqa: BLE001 - Redis hiccup: wait and carry on
            log.warning("notice queue not readable: %s", type(e).__name__)
            await asyncio.sleep(pause_s)
            continue
        if item is None:
            continue
        try:
            notice = json.loads(item[1])
            text = text_of(notice) if isinstance(notice, dict) else None
        except ValueError:
            text = None
        if text is None:
            log.warning("dropped a malformed approval notice")
            continue
        if await deliver(send, text, pause_s=pause_s):
            log.info("approval notice posted")
        else:
            log.error("approval notice not delivered")


async def amain() -> None:
    cfg = config_from_env()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    redis = aioredis.from_url(cfg.redis_url)
    async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
        log.info("notifier up (%s)", "webhook" if cfg.webhook_url else "fake slack")
        try:
            await run(redis, make_send(cfg, client), stop)
        finally:
            await redis.aclose()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    asyncio.run(amain())
