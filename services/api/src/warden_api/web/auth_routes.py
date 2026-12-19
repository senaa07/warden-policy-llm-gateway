"""POST /login, POST /logout, GET /session, POST /password under /api/v1."""

import asyncio
from typing import Annotated, Any

import asyncpg
from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from warden_common.errors import WardenError

from warden_api.web import auth_events as ev
from warden_api.web.app_state import pool_of
from warden_api.web.auth_events import record_auth_event
from warden_api.web.deps import cached_user, check_same_origin, csrf_checked
from warden_api.web.passwords import DUMMY_HASH, MIN_PASSWORD_LEN, hash_password, verify_password
from warden_api.web.run_queue import cancel_waiting
from warden_api.web.session_cache import bump, display_groups
from warden_api.web.sessions import (
    ABSOLUTE_SECONDS,
    COOKIE,
    SessionUser,
    create_session,
    csrf_token_for,
    hash_session_id,
    parse_roles,
    revoke_session,
    revoke_sessions,
)
from warden_api.web.throttle import LoginLocked, Throttle, mirror_failed, mirror_succeeded

router = APIRouter(prefix="/api/v1")

_argon_slots = asyncio.Semaphore(4)
_COOKIE_ATTRS = "HttpOnly; Secure; SameSite=Strict; Path=/"


class LoginBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class PasswordBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=MIN_PASSWORD_LEN, max_length=256)


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _set_cookie(response: Response, raw: str) -> None:
    response.headers.append(
        "set-cookie", f"{COOKIE}={raw}; Max-Age={ABSOLUTE_SECONDS}; {_COOKIE_ATTRS}"
    )


def _clear_cookie(response: Response) -> None:
    response.headers.append("set-cookie", f"{COOKIE}=; Max-Age=0; {_COOKIE_ATTRS}")


def _login_failed() -> WardenError:
    return WardenError("LOGIN_FAILED", "invalid username or password", 401)


def _locked() -> WardenError:
    return WardenError("LOGIN_LOCKED", "too many failed attempts, try again later", 429)


SLOT_TIMEOUT_S = 5.0


async def _verify(password_hash: str, password: str) -> bool:
    """Argon2 verify (64 MiB each) in a thread, at most 4 at once; a request that cannot get a
    slot in time is refused 503 LOGIN_BUSY (the same for known and unknown users)."""
    try:
        await asyncio.wait_for(_argon_slots.acquire(), SLOT_TIMEOUT_S)
    except TimeoutError:
        raise WardenError("LOGIN_BUSY", "server busy, try again shortly", 503) from None
    try:
        return await asyncio.to_thread(verify_password, password_hash, password)
    finally:
        _argon_slots.release()


def _throttle(request: Request) -> Throttle:
    return Throttle(request.app.state.redis)


async def _checked(
    throttle: Throttle, pool: asyncpg.Pool, username: str, principal: str | None, ip: str
) -> None:
    """Reserve an attempt before any slow work; a refused one is audited (no secrets)."""
    try:
        await throttle.check(username, ip)
    except LoginLocked as e:
        if await throttle.first_blocked_log(
            username, ip, e.reason
        ):  # bounded: once per key and window
            await record_auth_event(pool, ev.LOGIN_BLOCKED, principal, None, ip)
        raise


async def _record_failure(
    pool: asyncpg.Pool,
    throttle: Throttle,
    username: str,
    principal: str | None,
    ip: str,
    kind: str,
    actor: str | None,
) -> None:
    """Count a failed attempt: the mirror update and the audit events are one transaction (one
    commit) whether or not the username exists, so both paths cost the same."""
    locked = await throttle.failed(username, ip)
    count = await throttle.failure_count(username)
    async with pool.acquire() as conn, conn.transaction():
        await mirror_failed(conn, username, count, locked)
        await record_auth_event(conn, kind, principal, actor, ip)
        if locked:
            await record_auth_event(conn, ev.LOCKOUT, principal, actor, ip)


async def _verified(
    throttle: Throttle, pool: asyncpg.Pool, username: str, ip: str, hash_: str, password: str
) -> bool:
    try:
        return await _verify(hash_, password)
    except WardenError:  # busy: this attempt never got verified, it does not count
        await throttle.release(username, ip)
        raise


@router.post("/login")
async def login(body: LoginBody, request: Request) -> Response:
    check_same_origin(request)
    pool = await pool_of(request)
    ip = _ip(request)
    throttle = _throttle(request)
    await _checked(throttle, pool, body.username, None, ip)
    row = await pool.fetchrow(
        "SELECT c.password_hash, p.attributes->'roles' AS roles FROM user_credentials c "
        "JOIN principals p ON p.id = c.principal_id "
        "WHERE c.principal_id = $1 AND p.kind = 'user' AND p.disabled_at IS NULL",
        body.username,
    )
    # unknown user: verify against the dummy hash so both failures cost the same
    ok = await _verified(
        throttle,
        pool,
        body.username,
        ip,
        row["password_hash"] if row else DUMMY_HASH,
        body.password,
    )
    known = body.username if row is not None else None
    if row is None or not ok:
        await _record_failure(pool, throttle, body.username, known, ip, ev.LOGIN_FAILED, None)
        raise _login_failed()
    # insert only if the credential is still the one verified: a password change landing in
    # between has already revoked, and must not be outlived by this login
    raw = await create_session(pool, body.username, row["password_hash"])
    if raw is None:
        await _record_failure(
            pool, throttle, body.username, body.username, ip, ev.LOGIN_FAILED, None
        )
        raise _login_failed()
    await throttle.succeeded(body.username, ip)
    if old := request.cookies.get(COOKIE):
        await revoke_session(pool, hash_session_id(old))  # a re-login ends the presented session
        await bump(request, "sessions")
    async with pool.acquire() as conn, conn.transaction():
        await mirror_succeeded(conn, body.username)
        await record_auth_event(conn, ev.LOGIN_OK, body.username, body.username, ip)
    out = JSONResponse({"principal_id": body.username, "roles": sorted(parse_roles(row["roles"]))})
    _set_cookie(out, raw)
    return out


@router.post("/logout")
async def logout(request: Request, user: Annotated[SessionUser, Depends(csrf_checked)]) -> Response:
    pool = await pool_of(request)
    await revoke_session(pool, user.session_hash)
    await bump(request, "sessions")  # the next request is refused at once, not when the worker runs
    await record_auth_event(pool, ev.LOGOUT, user.principal_id, user.principal_id, _ip(request))
    out = Response(status_code=204)
    _clear_cookie(out)
    return out


@router.get("/session")
async def session(
    request: Request, user: Annotated[SessionUser, Depends(cached_user)]
) -> dict[str, Any]:
    # display only: the roles and groups here authorise nothing (every other route re-checks)
    groups = await display_groups(request, await pool_of(request), user.principal_id)
    return {
        "principal_id": user.principal_id,
        "roles": sorted(user.roles),
        "groups": groups,
        "csrf_token": csrf_token_for(request.cookies[COOKIE]),
    }


@router.post("/password")
async def change_password(
    body: PasswordBody, request: Request, user: Annotated[SessionUser, Depends(csrf_checked)]
) -> Response:
    pool = await pool_of(request)
    ip = _ip(request)
    throttle = _throttle(request)
    # a stolen session must not be able to guess the current password: same throttle as login
    await _checked(throttle, pool, user.principal_id, user.principal_id, ip)
    current = await pool.fetchval(
        "SELECT password_hash FROM user_credentials WHERE principal_id = $1", user.principal_id
    )
    if current is None:
        await throttle.release(user.principal_id, ip)
        raise WardenError("PASSWORD_INVALID", "current password is wrong", 403)
    if not await _verified(throttle, pool, user.principal_id, ip, current, body.current_password):
        await _record_failure(
            pool, throttle, user.principal_id, user.principal_id, ip, ev.PASSWORD_FAILED,
            user.principal_id,
        )  # fmt: skip
        raise WardenError("PASSWORD_INVALID", "current password is wrong", 403)
    new_hash = await asyncio.to_thread(hash_password, body.new_password)
    async with pool.acquire() as conn, conn.transaction():
        await conn.execute(
            "UPDATE user_credentials SET password_hash = $2, password_changed_at = now(), "
            "failed_count = 0, locked_until = NULL WHERE principal_id = $1",
            user.principal_id,
            new_hash,
        )
        revoked = await revoke_sessions(conn, user.principal_id)  # including this one
        cancelled = await cancel_waiting(conn, user.principal_id)  # the same as an admin's reset
        await record_auth_event(
            conn,
            ev.PASSWORD_CHANGED,
            user.principal_id,
            user.principal_id,
            ip,
            {"sessions_revoked": revoked},
        )
    wr = request.app.state.web_runs
    if wr is not None and cancelled:
        await wr.end_cancelled(user.principal_id, cancelled)
    await bump(request, "sessions")
    await throttle.succeeded(user.principal_id, ip)
    out = Response(status_code=204)
    _clear_cookie(out)
    return out
