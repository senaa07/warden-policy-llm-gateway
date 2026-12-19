"""Admin routes for users: list, create, change roles/groups/disabled, reset a password.

Every route is admin-only and CSRF-checked (require_role) and writes to `auth_events`. A change of
roles, groups or the disabled state ends that user's sessions and tells every firewall to drop its
cached labels (Redis `warden:labels`). The last enabled admin cannot be disabled or demoted, and
an admin cannot disable themself.
"""

import asyncio
import json
import logging
from typing import Annotated, Any, Literal

import asyncpg
import redis.asyncio as aioredis
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from warden_common.errors import WardenError

from warden_api.web import auth_events as ev
from warden_api.web.app_state import pool_of
from warden_api.web.auth_events import Db, record_auth_event
from warden_api.web.deps import require_role
from warden_api.web.passwords import MIN_PASSWORD_LEN, hash_password
from warden_api.web.run_queue import cancel_waiting
from warden_api.web.session_cache import bump
from warden_api.web.sessions import SessionUser, parse_roles, revoke_sessions

router = APIRouter(prefix="/api/v1/admin/users")

LABELS_CHANNEL = "warden:labels"  # same message as `make labels-invalidate`
LABELS_MESSAGE = "changed"
LABELS_PUBLISH_TRIES = 3
log = logging.getLogger(__name__)
Admin = Annotated[SessionUser, Depends(require_role("admin"))]
# Ids no user may have: `public` is the universal reader token and "$user" becomes the run user's id,
# so a user called public would widen their outputs to everyone; the others are the firewall's caller
# names. (group:/role:/agent:/service: prefixes cannot match UserId, which has no colon.) The same list is
# a CHECK on principals (migration 20261221000003_drop_group_approvers.sql): keep them in step.
RESERVED_IDS = frozenset(
    [
        "public",
        "system",
        "anonymous",
        "everyone",
        "api",
        "cli",
        "egress",
        "adapter",
        "sandboxmgr",
        "gateway",
        "notifier",
        "firewall",
        "warden",
    ]
)
Role = Literal["employee", "approver", "admin"]
UserId = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{1,31}$")]
GroupId = Annotated[str, Field(pattern=r"^group:[a-z0-9_-]{1,64}$")]
Password = Annotated[str, Field(min_length=MIN_PASSWORD_LEN, max_length=256)]
_LOCK = "SELECT pg_advisory_xact_lock(hashtext('warden-admin-users'))"


class CreateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: UserId
    name: str = Field(min_length=1, max_length=100)
    email: str = Field(min_length=3, max_length=200, pattern=r"^[^@\s]+@[^@\s]+$")
    roles: list[Role] = Field(max_length=3)
    groups: list[GroupId] = Field(max_length=50)
    password: Password


class PatchBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    roles: list[Role] | None = Field(default=None, max_length=3)
    groups: list[GroupId] | None = Field(default=None, max_length=50)
    disabled: bool | None = None


class PasswordBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: Password


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _attrs(raw: object) -> dict[str, Any]:
    value = json.loads(raw) if isinstance(raw, str) else raw
    return value if isinstance(value, dict) else {}


def _view(row: asyncpg.Record, rules: dict[str, list[str]]) -> dict[str, Any]:
    """`groups` are the groups an admin sets; `automatic_groups` follow from a rule (group_rules) and
    are shown with the groups they require. Neither can be set through the API."""
    a = _attrs(row["attributes"])
    return {
        "id": row["id"],
        "name": row["name"],
        "email": a.get("email", ""),
        "roles": sorted(parse_roles(a.get("roles"))),
        "groups": [g for g in row["groups"] if g not in rules],
        "automatic_groups": [{"id": g, "requires": rules[g]} for g in row["groups"] if g in rules],
        "disabled": row["disabled_at"] is not None,
    }


_SELECT = (
    "SELECT p.id, p.name, p.attributes, p.disabled_at, coalesce(array_agg(gm.group_id "
    "ORDER BY gm.group_id) FILTER (WHERE gm.group_id IS NOT NULL), '{}') AS groups "
    "FROM principals p LEFT JOIN group_members gm ON gm.member_id = p.id "
    "WHERE p.kind = 'user' __WHERE__ GROUP BY p.id ORDER BY p.id"
)


async def _rules(conn: Db) -> dict[str, list[str]]:
    """Rule-based groups: id -> the groups they require (migration 20261222000004_group_rules.sql)."""
    return {
        r["group_id"]: list(r["requires"])
        for r in await conn.fetch("SELECT group_id, requires FROM group_rules ORDER BY group_id")
    }


async def _automatic_of(conn: Db, uid: str) -> list[str]:
    return [
        r["group_id"]
        for r in await conn.fetch(
            "SELECT gm.group_id FROM group_members gm JOIN group_rules gr ON gr.group_id = gm.group_id"
            " WHERE gm.member_id = $1 ORDER BY gm.group_id",
            uid,
        )
    ]


async def _one(conn: Db, uid: str) -> dict[str, Any] | None:
    row = await conn.fetchrow(_SELECT.replace("__WHERE__", "AND p.id = $1"), uid)
    return _view(row, await _rules(conn)) if row else None


async def _publish_labels(request: Request) -> None:
    """Tell every firewall to drop its label cache. The change is already committed, so a publish
    that still fails after 3 tries is answered 503 (not a bare 500): the caller must know the
    change is saved but not announced. Each firewall also drops its label cache after at most 30 s
    (values.labelCacheMaxAge), which bounds the staleness; `make labels-invalidate` forces it."""
    for attempt in range(LABELS_PUBLISH_TRIES):
        try:
            await request.app.state.redis.publish(LABELS_CHANNEL, LABELS_MESSAGE)
            return
        except (aioredis.RedisError, OSError) as e:
            log.error(
                "warden:labels publish failed (attempt %d): %s", attempt + 1, type(e).__name__
            )
            await asyncio.sleep(0.1 * (attempt + 1))
    raise WardenError(
        "LABELS_NOT_REFRESHED",
        "saved, but the firewalls were not told: they refresh within 30 s, or run make labels-invalidate",
        503,
    )


async def _check_groups(conn: Db, groups: list[str]) -> None:
    found = await conn.fetch(
        "SELECT id FROM principals WHERE kind = 'group' AND id = ANY($1)", groups
    )
    missing = sorted(set(groups) - {r["id"] for r in found})
    if missing:
        raise WardenError("UNKNOWN_GROUP", f"no such group: {missing[0]}", 422)
    automatic = sorted(set(groups) & set(await _rules(conn)))
    if automatic:  # membership follows from the rule; ticking it is refused, never silently ignored
        raise WardenError(
            "AUTOMATIC_GROUP", f"{automatic[0]} is automatic: it follows from its rule", 422
        )


async def _set_groups(conn: Db, uid: str, groups: list[str]) -> None:
    # only the groups an admin sets: the automatic rows are the database's to keep in step
    await conn.execute(
        "DELETE FROM group_members WHERE member_id = $1"
        " AND group_id NOT IN (SELECT group_id FROM group_rules)",
        uid,
    )
    for g in groups:
        await conn.execute(
            "INSERT INTO group_members (group_id, member_id) VALUES ($1, $2)", g, uid
        )


async def _drop_waiting(request: Request, user_id: str, run_ids: list[str]) -> None:
    """After the commit: the ended runs leave Redis and the parked set, their streams end."""
    wr = request.app.state.web_runs
    if wr is not None and run_ids:
        await wr.end_cancelled(user_id, run_ids)


@router.get("")
async def list_users(request: Request, _: Admin) -> dict[str, Any]:
    pool = await pool_of(request)
    rows = await pool.fetch(_SELECT.replace("__WHERE__", ""))
    rules = await _rules(pool)
    # every group an admin may set, also one nobody is in yet (a position group between two holders)
    options = await pool.fetch("SELECT id FROM principals WHERE kind = 'group' ORDER BY id")
    return {
        "users": [_view(r, rules) for r in rows],
        "groups": [o["id"] for o in options if o["id"] not in rules],
    }


@router.post("", status_code=201)
async def create_user(request: Request, body: CreateBody, admin: Admin) -> dict[str, Any]:
    if body.id in RESERVED_IDS:
        raise WardenError("RESERVED_ID", "that id is reserved", 422)
    pw_hash = await asyncio.to_thread(hash_password, body.password)
    roles, groups = sorted(set(body.roles)), sorted(set(body.groups))
    pool = await pool_of(request)
    async with pool.acquire() as conn, conn.transaction():
        await conn.execute(_LOCK)
        if await conn.fetchval("SELECT 1 FROM principals WHERE id = $1", body.id):
            raise WardenError("USER_EXISTS", "that id is already taken", 409)
        await _check_groups(conn, groups)
        await conn.execute(
            "INSERT INTO principals (id, kind, name, attributes) VALUES ($1, 'user', $2, $3::jsonb)",
            body.id,
            body.name,
            json.dumps({"email": body.email, "roles": roles}),
        )
        await conn.execute(
            "INSERT INTO user_credentials (principal_id, password_hash) VALUES ($1, $2)",
            body.id,
            pw_hash,
        )
        await _set_groups(conn, body.id, groups)
        await record_auth_event(
            conn,
            ev.USER_CREATED,
            body.id,
            admin.principal_id,
            _ip(request),
            {
                "roles": roles,
                "groups": groups,
                "automatic_gained": await _automatic_of(conn, body.id),
            },
        )
        out = await _one(conn, body.id)
    await bump(request, "org")
    await _publish_labels(request)
    assert out is not None
    return out


@router.patch("/{user_id}")
async def patch_user(
    request: Request, user_id: UserId, body: PatchBody, admin: Admin
) -> dict[str, Any]:
    if body.roles is None and body.groups is None and body.disabled is None:
        raise WardenError("BAD_REQUEST", "give roles, groups or disabled", 422)
    ip = _ip(request)
    pool = await pool_of(request)
    changed = False
    cancelled: list[str] = []
    async with pool.acquire() as conn, conn.transaction():
        await conn.execute(_LOCK)
        # NO KEY UPDATE: a membership insert made elsewhere (its foreign key check takes KEY SHARE on this
        # row) must not wait on us while we wait for the group lock it holds: that was a deadlock
        row = await conn.fetchrow(
            "SELECT attributes, disabled_at FROM principals WHERE id = $1 AND kind = 'user'"
            " FOR NO KEY UPDATE",
            user_id,
        )
        if row is None:
            raise WardenError("NOT_FOUND", "no such user", 404)
        if body.disabled and user_id == admin.principal_id:
            raise WardenError("SELF_DISABLE", "you cannot disable your own account", 409)
        old_roles = sorted(parse_roles(_attrs(row["attributes"]).get("roles")))
        was_disabled = row["disabled_at"] is not None
        new_roles = sorted(set(body.roles)) if body.roles is not None else old_roles
        now_disabled = body.disabled if body.disabled is not None else was_disabled
        if (
            "admin" in old_roles
            and not was_disabled
            and ("admin" not in new_roles or now_disabled)
            and not await conn.fetchval(
                "SELECT 1 FROM principals WHERE kind = 'user' AND disabled_at IS NULL"
                " AND id <> $1 AND attributes->'roles' @> '\"admin\"'::jsonb",
                user_id,
            )
        ):
            raise WardenError("LAST_ADMIN", "the last enabled admin cannot be removed", 409)
        revoke = False
        if new_roles != old_roles:
            await conn.execute(
                "UPDATE principals SET attributes = jsonb_set(attributes, '{roles}', $2::jsonb)"
                " WHERE id = $1",
                user_id,
                json.dumps(new_roles),
            )
            await record_auth_event(
                conn,
                ev.ROLE_CHANGED,
                user_id,
                admin.principal_id,
                ip,
                {"from": old_roles, "to": new_roles},
            )
            changed = revoke = True
        if body.groups is not None:
            new_groups = sorted(set(body.groups))
            await _check_groups(conn, new_groups)
            auto_before = await _automatic_of(conn, user_id)
            old_groups = [
                r["group_id"]
                for r in await conn.fetch(
                    "SELECT group_id FROM group_members WHERE member_id = $1"
                    " AND group_id NOT IN (SELECT group_id FROM group_rules) ORDER BY group_id",
                    user_id,
                )
            ]
            if new_groups != old_groups:
                await _set_groups(conn, user_id, new_groups)
                auto_after = await _automatic_of(conn, user_id)
                # the audit log shows what the change gave or took away through rules (ids only)
                await record_auth_event(
                    conn,
                    ev.GROUPS_CHANGED,
                    user_id,
                    admin.principal_id,
                    ip,
                    {
                        "from": old_groups,
                        "to": new_groups,
                        "automatic_gained": sorted(set(auto_after) - set(auto_before)),
                        "automatic_lost": sorted(set(auto_before) - set(auto_after)),
                    },
                )
                changed = revoke = True
        if now_disabled != was_disabled:
            await conn.execute(
                "UPDATE principals SET disabled_at = CASE WHEN $2 THEN now() END WHERE id = $1",
                user_id,
                now_disabled,
            )
            kind = ev.USER_DISABLED if now_disabled else ev.USER_ENABLED
            await record_auth_event(conn, kind, user_id, admin.principal_id, ip)
            changed = True
            revoke = revoke or now_disabled
            if now_disabled:  # what a disabled user asked before must not run on
                cancelled = await cancel_waiting(conn, user_id)
        if revoke:
            await revoke_sessions(conn, user_id)
        out = await _one(conn, user_id)
    await _drop_waiting(request, user_id, cancelled)
    if changed:  # roles, groups, disabled: the next request sees it, not when the worker runs
        await bump(request, "org", "sessions")
        await _publish_labels(request)
    assert out is not None
    return out


@router.post("/{user_id}/password", status_code=204)
async def reset_password(
    request: Request, user_id: UserId, body: PasswordBody, admin: Admin
) -> None:
    pw_hash = await asyncio.to_thread(hash_password, body.password)
    pool = await pool_of(request)
    cancelled: list[str] = []
    async with pool.acquire() as conn, conn.transaction():
        if not await conn.fetchval(
            "SELECT 1 FROM principals WHERE id = $1 AND kind = 'user'", user_id
        ):
            raise WardenError("NOT_FOUND", "no such user", 404)
        await conn.execute(
            "INSERT INTO user_credentials (principal_id, password_hash) VALUES ($1, $2)"
            " ON CONFLICT (principal_id) DO UPDATE SET password_hash = $2,"
            " password_changed_at = now(), failed_count = 0, locked_until = NULL",
            user_id,
            pw_hash,
        )
        await revoke_sessions(conn, user_id)
        cancelled = await cancel_waiting(conn, user_id)  # an attacker's queued runs must not start
        await record_auth_event(conn, ev.PASSWORD_RESET, user_id, admin.principal_id, _ip(request))
    await _drop_waiting(request, user_id, cancelled)
    await bump(request, "sessions")
