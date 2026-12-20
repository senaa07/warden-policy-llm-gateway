"""Cached sessions and groups (spec 7). Postgres stays the truth; this only saves reads.

`sess:<session hash>` holds the principal, roles and absolute expiry; `prin:<user id>` the user's
enabled groups. Both are sealed (the key name is the associated data), strictly checked when read
(anything invalid is a miss and is deleted) and written only through `Cache.put` with a snapshot
taken BEFORE the Postgres read, so a revoke, role or group change during the read wins.
Never in a key, a value outside the seal or a log: the session token (only its stored hash), a password.
"""

import json
import logging
import time
from typing import Any

from fastapi import Request

from warden_api.cache import Cache, Sealer, Snapshot
from warden_api.rag_search import principals_of
from warden_api.web.app_state import cache_of, sealer_of
from warden_api.web.sessions import SessionUser

log = logging.getLogger(__name__)

TTL_S = 60  # also the most `last_seen_at` can lag: an entry is stored right after a real touch
SESSION_TOPICS = ("sessions", "org")  # a revoke, or a role / disabled / group change
GROUP_TOPICS = ("org",)
SEAL_SESSION = "session"
SEAL_GROUPS = "groups"
VERSION = 1
_MAX = 200


def session_key(session_hash: str) -> str:
    return "sess:" + session_hash


def groups_key(user_id: str) -> str:
    return "prin:" + user_id


def _is_ids(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) and 0 < len(x) <= _MAX for x in v)


def encode_session(sealer: Sealer, key: str, user: SessionUser, expires_at: float) -> bytes:
    body = {"v": VERSION, "p": user.principal_id, "r": sorted(user.roles), "x": expires_at}
    return sealer.seal(SEAL_SESSION, json.dumps(body).encode(), key)


def decode_session(sealer: Sealer, key: str, blob: bytes, session_hash: str) -> SessionUser | None:
    """Strict: exactly the known fields and types, and not past its absolute expiry."""
    raw = sealer.open(SEAL_SESSION, blob, key)
    if raw is None:
        return None
    try:
        d = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(d, dict) or set(d) != {"v", "p", "r", "x"} or d["v"] != VERSION:
        return None
    p, r, x = d["p"], d["r"], d["x"]
    if not isinstance(p, str) or not 0 < len(p) <= _MAX or not _is_ids(r):
        return None
    if isinstance(x, bool) or not isinstance(x, int | float) or x <= time.time():
        return None
    return SessionUser(p, frozenset(r), session_hash)


def encode_groups(sealer: Sealer, key: str, groups: list[str]) -> bytes:
    return sealer.seal(SEAL_GROUPS, json.dumps({"v": VERSION, "g": sorted(groups)}).encode(), key)


def decode_groups(sealer: Sealer, key: str, blob: bytes) -> list[str] | None:
    raw = sealer.open(SEAL_GROUPS, blob, key)
    if raw is None:
        return None
    try:
        d = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(d, dict) or set(d) != {"v", "g"} or d["v"] != VERSION or not _is_ids(d["g"]):
        return None
    return list(d["g"])


class AuthCache:
    def __init__(self, cache: Cache, sealer: Sealer) -> None:
        self.cache, self.sealer = cache, sealer

    # --- sessions ------------------------------------------------------------------------------
    async def snapshot(self, topics: tuple[str, ...]) -> Snapshot | None:
        return await self.cache.snapshot(topics)

    async def session(self, session_hash: str) -> SessionUser | None:
        key = session_key(session_hash)
        blob = await self.cache.get(key, SESSION_TOPICS)
        if blob is None:
            return None
        user = decode_session(self.sealer, key, blob, session_hash)
        if user is None:  # poisoned, foreign or expired: a miss, and gone
            await self.cache.delete(key)
        return user

    async def save_session(self, snap: Snapshot | None, user: SessionUser) -> None:
        ttl = min(TTL_S, int(user.left_s))
        if snap is None or ttl < 1:
            return
        key = session_key(user.session_hash)
        blob = encode_session(self.sealer, key, user, time.time() + user.left_s)
        await self.cache.put(key, blob, snap, ttl)

    # --- groups (display only: the firewall, rag.search and the answer key read Postgres) ------
    async def groups(self, pool: Any, user_id: str) -> list[str]:
        key = groups_key(user_id)
        blob = await self.cache.get(key, GROUP_TOPICS)
        if blob is not None:
            got = decode_groups(self.sealer, key, blob)
            if got is not None:
                return got
            await self.cache.delete(key)
        snap = await self.cache.snapshot(GROUP_TOPICS)  # before the read
        principals = await principals_of(pool, user_id)
        groups = principals[2:]  # [user, public, *groups]; a missing or disabled user has none
        if principals and snap is not None:
            await self.cache.put(key, encode_groups(self.sealer, key, groups), snap, TTL_S)
        return groups


def auth_cache(request: Request) -> AuthCache | None:
    cache, sealer = cache_of(request), sealer_of(request)
    if cache is None or sealer is None or not cache.enabled:
        return None
    return AuthCache(cache, sealer)


async def bump(request: Request, *topics: str) -> None:
    """Right after the commit of a change that must show at once. Best effort and never raises: if
    it fails (cache Redis down or slow) the outbox row of the same change is applied by the worker,
    and with Redis down nothing is served from the cache anyway."""
    cache = cache_of(request)
    if cache is not None:
        await cache.bump(*topics)


async def display_groups(request: Request, pool: Any, user_id: str) -> list[str]:
    """The user's enabled groups for display; Postgres when the cache is off."""
    ac = auth_cache(request)
    if ac is not None:
        return await ac.groups(pool, user_id)
    return (await principals_of(pool, user_id))[2:]
