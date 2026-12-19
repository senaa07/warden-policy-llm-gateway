"""Server-side sessions: the cookie holds a random 256-bit id, the table only its sha256."""

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, field

import asyncpg
from asyncpg.pool import PoolConnectionProxy

Db = asyncpg.Connection | asyncpg.Pool | PoolConnectionProxy

COOKIE = "__Host-warden_session"
IDLE_MINUTES = 30
ABSOLUTE_HOURS = 8
ABSOLUTE_SECONDS = ABSOLUTE_HOURS * 3600


@dataclass(frozen=True)
class SessionUser:
    principal_id: str
    roles: frozenset[str]
    session_hash: str
    # seconds until the absolute limit when read from Postgres (the cache entry's lifetime)
    left_s: float = field(default=0.0, compare=False)


def hash_session_id(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def csrf_token_for(raw_session_id: str) -> str:
    """The session's CSRF token: HMAC-SHA256 keyed with the raw 256-bit session id (decision of
    2026-12-16, to be recorded in the ADR). It is per-session, stable across tabs and not
    guessable without the cookie, and is recomputed from the cookie, never stored:
    user_sessions.csrf_hash is unused (left in the schema, always NULL)."""
    return hmac.new(raw_session_id.encode(), b"warden-csrf-v1", hashlib.sha256).hexdigest()


async def create_session(conn: Db, principal_id: str, verified_password_hash: str) -> str | None:
    """New session (new id every login: no fixation); returns the raw id for the cookie.

    The insert happens only while the principal is still an enabled
    user whose credential hash is still that value, in the same statement: a password change that
    landed after the verify (and already revoked) leaves no session behind. None when refused."""
    raw = secrets.token_urlsafe(32)  # 256 random bits
    r = await conn.execute(
        "INSERT INTO user_sessions (id, principal_id, expires_at) "
        "SELECT $1, c.principal_id, now() + make_interval(secs => $3) "
        "FROM user_credentials c JOIN principals p ON p.id = c.principal_id "
        "WHERE c.principal_id = $2 AND p.kind = 'user' AND p.disabled_at IS NULL "
        "AND c.password_hash = $4",
        hash_session_id(raw),
        principal_id,
        float(ABSOLUTE_SECONDS),
        verified_password_hash,
    )
    return raw if r.endswith(" 1") else None


async def touch_session(pool: asyncpg.Pool, session_hash: str) -> SessionUser | None:
    """The live session's user, or None when the session is unknown, revoked, idle > 30 min,
    older than 8 h or its principal is disabled / not a user. Bumps last_seen_at."""
    row = await pool.fetchrow(
        "UPDATE user_sessions s SET last_seen_at = now() FROM principals p "
        "WHERE s.id = $1 AND p.id = s.principal_id AND s.revoked_at IS NULL "
        "AND s.last_seen_at > now() - make_interval(mins => $2) "
        "AND s.created_at > now() - make_interval(hours => $3) "
        "AND s.expires_at > now() AND p.disabled_at IS NULL AND p.kind = 'user' "
        "RETURNING s.principal_id, p.attributes->'roles' AS roles, "
        "extract(epoch FROM least(s.expires_at, s.created_at + make_interval(hours => $3)) - now())"
        "::float8 AS left_s",
        session_hash,
        IDLE_MINUTES,
        ABSOLUTE_HOURS,
    )
    if row is None:
        return None
    return SessionUser(
        row["principal_id"], parse_roles(row["roles"]), session_hash, float(row["left_s"])
    )


def parse_roles(raw: object) -> frozenset[str]:
    value = json.loads(raw) if isinstance(raw, str) else raw
    if not isinstance(value, list):
        return frozenset()
    return frozenset(r for r in value if isinstance(r, str))


async def revoke_sessions(conn: Db, principal_id: str) -> int:
    """Revoke every live session of the principal; returns how many."""
    r = await conn.execute(
        "UPDATE user_sessions SET revoked_at = now() WHERE principal_id = $1 AND revoked_at IS NULL",
        principal_id,
    )
    return int(r.split()[-1])


async def revoke_session(conn: Db, session_hash: str) -> None:
    await conn.execute(
        "UPDATE user_sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL",
        session_hash,
    )


async def session_alive(pool: asyncpg.Pool, session_hash: str) -> bool:
    """Read-only: still revoked-free, inside the absolute limit, principal enabled. Ignores the
    idle limit and does not bump last_seen_at: a long-lived stream checks this, it is not a request."""
    return bool(
        await pool.fetchval(
            "SELECT 1 FROM user_sessions s JOIN principals p ON p.id = s.principal_id "
            "WHERE s.id = $1 AND s.revoked_at IS NULL AND s.expires_at > now() "
            "AND s.created_at > now() - make_interval(hours => $2) "
            "AND p.disabled_at IS NULL AND p.kind = 'user'",
            session_hash,
            ABSOLUTE_HOURS,
        )
    )
