"""The Slack approval notifier: BLPOP `warden:notify`, post one line per notice to the fake Slack.

Target: the mock backend's `#approvals` channel through `slack.acme.test:8100`, signed with the notifier's
own Ed25519 key (the backend accepts it for that one POST and nothing else). Real Slack is not wired
in M5: if WARDEN_SLACK_WEBHOOK_URL is set it is logged once and ignored.

Redis on core has no auth, so any queue item is untrusted: it must be exactly the five keys with
strict per-field formats (see `valid`), else it is dropped and only that fact is logged. A failed post
is retried at most 3 times, then logged (exception class only) and the loop goes on.
"""

import asyncio
import base64
import json
import logging
import os
import re
import signal
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import httpx
import jwt
import redis.asyncio as aioredis
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

log = logging.getLogger("warden_notifier")

QUEUE = "warden:notify"
KEYS = frozenset({"approval_id", "tool", "requester", "risk_tier", "inbox_path"})
CHANNEL = "approvals"
SENDER = "warden-notifier@acme.test"
ATTEMPTS = 3
POP_TIMEOUT_S = 5
RISK_TIERS = frozenset({"low", "medium", "high", "critical", "unknown"})
_APPROVAL_ID = re.compile(r"ap_[A-Za-z0-9_-]{1,64}")
_TOOL = re.compile(r"[A-Za-z0-9_-]{1,40}\.[A-Za-z0-9_-]{1,40}")
_REQUESTER = re.compile(r"[A-Za-z0-9_.@:-]{1,64}")


@dataclass(frozen=True)
class Config:
    redis_url: str
    slack_url: str = "http://slack.acme.test:8100"
    signing_key: str = ""
    webhook_configured: bool = False


def config_from_env(env: dict[str, str] | None = None) -> Config:
    e = os.environ if env is None else env
    return Config(
        redis_url=e["REDIS_URL"],
        slack_url=e.get("WARDEN_FAKE_SLACK_URL", "http://slack.acme.test:8100").rstrip("/"),
        signing_key=e["NOTIFIER_SIGNING_KEY"],
        webhook_configured=bool(e.get("WARDEN_SLACK_WEBHOOK_URL", "")),
    )


def mint(key_b64: str, ttl_s: int = 60) -> str:
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(key_b64))
    claims = {
        "sub": SENDER,
        "scope": "slack",
        "exp": int(time.time()) + ttl_s,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(claims, key, algorithm="EdDSA")


def valid(notice: Any) -> bool:
    """Exactly the five keys, each a string of the expected shape; the inbox path must be the
    approval's own."""
    if not isinstance(notice, dict) or set(notice) != KEYS:
        return False
    if not all(isinstance(v, str) for v in notice.values()):
        return False
    return bool(
        _APPROVAL_ID.fullmatch(notice["approval_id"])
        and _TOOL.fullmatch(notice["tool"])
        and _REQUESTER.fullmatch(notice["requester"])
        and notice["risk_tier"] in RISK_TIERS
        and notice["inbox_path"] == "/approvals/" + notice["approval_id"]
    )


def text_of(notice: dict[str, Any]) -> str:
    return (
        f"Approval needed: {notice['tool']} (risk {notice['risk_tier']}) requested by "
        f"{notice['requester']}. Review: {notice['inbox_path']}"
    )


Send = Callable[[str], Awaitable[None]]


def make_send(cfg: Config, client: httpx.AsyncClient) -> Send:
    async def send(text: str) -> None:
        r = await client.post(
            f"{cfg.slack_url}/v1/slack/channels/{CHANNEL}/messages",
            json={"text": text},
            headers={"Authorization": f"Bearer {mint(cfg.signing_key)}"},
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
        except ValueError:
            notice = None
        if not valid(notice):
            log.warning("dropped an invalid approval notice")
            continue
        if await deliver(send, text_of(notice), pause_s=pause_s):
            log.info("approval notice posted")
        else:
            log.error("approval notice not delivered")


def setup_logging() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    for noisy in ("httpx", "httpcore"):  # httpx logs every request URL at INFO
        logging.getLogger(noisy).setLevel(logging.WARNING)


async def amain() -> None:
    cfg = config_from_env()
    if cfg.webhook_configured:
        log.warning(
            "WARDEN_SLACK_WEBHOOK_URL is set but real Slack is not wired: using the fake Slack"
        )
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    redis = aioredis.from_url(
        cfg.redis_url, socket_timeout=POP_TIMEOUT_S + 10
    )  # longer than BLPOP's wait
    async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
        log.info("notifier up (fake slack)")
        try:
            await run(redis, make_send(cfg, client), stop)
        finally:
            await redis.aclose()


if __name__ == "__main__":
    setup_logging()
    asyncio.run(amain())
