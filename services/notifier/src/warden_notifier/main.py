"""The Slack approval notifier: read the stream `warden:notices` (consumer group), post one line per
notice to the fake Slack, and acknowledge only after the post worked. A notice taken and not
acknowledged (this process died) is taken over after STALE_MS; after 3 deliveries it is dead (moved
to `warden:notices:dead`, no content in it). A repeated notice is possible, a lost one is not.

Target: the mock backend's `#approvals` channel through `slack.acme.test:8100`, signed with the notifier's
own Ed25519 key (the backend accepts it for that one POST and nothing else). Real Slack is not wired
in M5: if WARDEN_SLACK_WEBHOOK_URL is set it is logged once and ignored.

Redis on core has no auth, so any queue item is untrusted: it must be exactly the five keys with
strict per-field formats (see `valid`), else it is dropped and only that fact is logged. A failed post
is left unacknowledged and tried again (3 deliveries), then logged (exception class only).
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

STREAM = "warden:notices"
DEAD = "warden:notices:dead"
GROUP = "notifier"
OLD_LIST = "warden:notify"  # before the stream: moved over at the first start, then deleted
STREAM_MAX = 1000
DEAD_MAX = 100
STALE_MS = 15_000
DELIVERIES = 3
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


def _s(v: Any) -> str:
    return v.decode() if isinstance(v, bytes) else str(v)


async def move_old_list(redis: Any) -> None:
    """Items still in the old list go to the stream, then the list is dropped by its exact name."""
    items = await redis.lrange(OLD_LIST, 0, -1)
    for it in items:
        await redis.xadd(STREAM, {"notice": _s(it)}, maxlen=STREAM_MAX)
    if items:
        await redis.ltrim(OLD_LIST, len(items), -1)  # a notice pushed meanwhile stays
    if not await redis.llen(OLD_LIST):
        await redis.delete(OLD_LIST)


async def _ensure(redis: Any) -> None:
    try:
        await redis.xgroup_create(STREAM, GROUP, id="0", mkstream=True)
    except aioredis.ResponseError as e:
        if "BUSYGROUP" not in str(e):
            raise


async def _done(redis: Any, mid: Any) -> None:
    async with redis.pipeline(transaction=True) as p:
        p.xack(STREAM, GROUP, mid)
        p.xdel(STREAM, mid)
        await p.execute()


async def _handle(redis: Any, send: Send, mid: Any, fields: Any, pause_s: float) -> None:
    try:
        notice = json.loads(_s(dict(fields).get(b"notice", dict(fields).get("notice", ""))))
    except ValueError:
        notice = None
    if not valid(notice):
        log.warning("dropped an invalid approval notice")
        await _done(redis, mid)
        return
    if await deliver(send, text_of(notice), attempts=1, pause_s=pause_s):
        await _done(redis, mid)  # acknowledged only after the post worked
        log.info("approval notice posted")


async def _dead_ones(redis: Any, stale_ms: int) -> None:
    """Entries delivered DELIVERIES times without an acknowledgement are dead."""
    for p in await redis.xpending_range(STREAM, GROUP, "-", "+", 50):
        if p["times_delivered"] >= DELIVERIES and p["time_since_delivered"] >= stale_ms:
            await redis.xadd(
                DEAD, {"id": _s(p["message_id"]), "code": "NOT_DELIVERED"}, maxlen=DEAD_MAX
            )
            await _done(redis, p["message_id"])
            log.error("approval notice not delivered")


async def run(
    redis: Any,
    send: Send,
    stop: asyncio.Event,
    pop_timeout_s: int = POP_TIMEOUT_S,
    pause_s: float = 1.0,
    stale_ms: int = STALE_MS,
    consumer: str = "notifier-1",
) -> None:
    await _ensure(redis)
    await move_old_list(redis)
    while not stop.is_set():
        try:
            await _dead_ones(redis, stale_ms)
            got = await redis.xautoclaim(
                STREAM, GROUP, consumer, min_idle_time=stale_ms, start_id="0-0", count=10
            )
            entries = [e for e in got[1] if e and e[1] is not None]
            fresh = await redis.xreadgroup(
                GROUP, consumer, {STREAM: ">"}, count=10, block=pop_timeout_s * 1000 or None
            )
            entries += [e for _, es in (fresh or []) for e in es]
            for mid, fields in entries:
                await _handle(redis, send, mid, fields, pause_s)
        except aioredis.ResponseError as e:
            if "NOGROUP" in str(e):
                await _ensure(redis)
                continue
            log.warning("notice stream not readable: %s", type(e).__name__)
            await asyncio.sleep(pause_s)
        except Exception as e:  # noqa: BLE001 - Redis hiccup: wait and carry on
            log.warning("notice stream not readable: %s", type(e).__name__)
            await asyncio.sleep(pause_s)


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
    )  # longer than the stream read's wait
    async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
        log.info("notifier up (fake slack)")
        try:
            await run(redis, make_send(cfg, client), stop)
        finally:
            await redis.aclose()


if __name__ == "__main__":
    setup_logging()
    asyncio.run(amain())
