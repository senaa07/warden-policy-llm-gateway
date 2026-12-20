"""Append-only `auth_events` writer. Never pass a password, session id or hash in `detail`."""

import json
from typing import Any

import asyncpg
from asyncpg.pool import PoolConnectionProxy

Db = asyncpg.Connection | asyncpg.Pool | PoolConnectionProxy

LOGIN_OK = "login_ok"
LOGIN_FAILED = "login_failed"
LOCKOUT = "lockout"
LOGIN_BLOCKED = "login_blocked"
LOGOUT = "logout"
PASSWORD_CHANGED = "password_changed"
PASSWORD_FAILED = "password_failed"


async def record_auth_event(
    conn: Db,
    kind: str,
    principal_id: str | None,
    actor_id: str | None,
    ip: str | None,
    detail: dict[str, Any] | None = None,
) -> None:
    await conn.execute(
        "INSERT INTO auth_events (kind, principal_id, actor_id, ip, detail) "
        "VALUES ($1, $2, $3, $4, $5::jsonb)",
        kind,
        principal_id,
        actor_id,
        ip,
        json.dumps(detail or {}),
    )


USER_CREATED = "user_created"
ROLE_CHANGED = "role_changed"
GROUPS_CHANGED = "groups_changed"
USER_DISABLED = "user_disabled"
USER_ENABLED = "user_enabled"
PASSWORD_RESET = "password_reset"
AGENT_REVOKED = "agent_revoked"
AGENT_RESTORED = "agent_restored"
TOOLS_SYNCED = "tools_synced"
TOOL_APPROVED = "tool_approved"
POLICY_ACTIVATED = "policy_activated"
SETTING_CHANGED = "setting_changed"
DEMO_RESET = "demo_reset"
CACHE_CLEARED = "cache_cleared"
