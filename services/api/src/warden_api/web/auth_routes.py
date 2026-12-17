"""POST /login, POST /logout, GET /session, POST /password under /api/v1."""

import asyncio
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from warden_common.errors import WardenError

from warden_api.web import auth_events as ev
from warden_api.web.app_state import pool_of
from warden_api.web.auth_events import record_auth_event
from warden_api.web.deps import check_same_origin, csrf_checked, current_user
from warden_api.web.passwords import DUMMY_HASH, MIN_PASSWORD_LEN, hash_password, verify_password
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
from warden_api.web.throttle import LoginThrottle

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


async def _verify(password_hash: str, password: str) -> bool:
    async with _argon_slots:  # each verify holds 64 MiB: bound how many run at once
        return await asyncio.to_thread(verify_password, password_hash, password)


def _throttle(request: Request) -> LoginThrottle:
    return LoginThrottle(request.app.state.redis)


@router.post("/login")
async def login(body: LoginBody, request: Request) -> Response:
    check_same_origin(request)
    pool = await pool_of(request)
    ip = _ip(request)
    throttle = _throttle(request)
    if await throttle.blocked(body.username, ip):
        raise _locked()
    row = await pool.fetchrow(
        "SELECT c.password_hash, p.attributes->'roles' AS roles FROM user_credentials c "
        "JOIN principals p ON p.id = c.principal_id "
        "WHERE c.principal_id = $1 AND p.kind = 'user' AND p.disabled_at IS NULL",
        body.username,
    )
    # unknown user: verify against the dummy hash so both failures cost the same
    ok = await _verify(row["password_hash"] if row else DUMMY_HASH, body.password)
    if row is None or not ok:
        locked = await throttle.failure(body.username, ip)
        known = body.username if row is not None else None
        await record_auth_event(pool, ev.LOGIN_FAILED, known, None, ip)
        if locked:
            await record_auth_event(pool, ev.LOCKOUT, known, None, ip)
        raise _login_failed()
    await throttle.success(body.username)
    # insert only if the credential is still the one verified: a password change landing in
    # between has already revoked, and must not be outlived by this login
    raw = await create_session(pool, body.username, row["password_hash"])
    if raw is None:
        await record_auth_event(pool, ev.LOGIN_FAILED, body.username, None, ip)
        raise _login_failed()
    if old := request.cookies.get(COOKIE):
        await revoke_session(pool, hash_session_id(old))  # a re-login ends the presented session
    await record_auth_event(pool, ev.LOGIN_OK, body.username, body.username, ip)
    out = JSONResponse({"principal_id": body.username, "roles": sorted(parse_roles(row["roles"]))})
    _set_cookie(out, raw)
    return out


@router.post("/logout")
async def logout(request: Request, user: Annotated[SessionUser, Depends(csrf_checked)]) -> Response:
    pool = await pool_of(request)
    await revoke_session(pool, user.session_hash)
    await record_auth_event(pool, ev.LOGOUT, user.principal_id, user.principal_id, _ip(request))
    out = Response(status_code=204)
    _clear_cookie(out)
    return out


@router.get("/session")
async def session(
    request: Request, user: Annotated[SessionUser, Depends(current_user)]
) -> dict[str, Any]:
    return {
        "principal_id": user.principal_id,
        "roles": sorted(user.roles),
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
    if await throttle.blocked(user.principal_id, ip):
        raise _locked()
    current = await pool.fetchval(
        "SELECT password_hash FROM user_credentials WHERE principal_id = $1", user.principal_id
    )
    if current is None or not await _verify(current, body.current_password):
        if await throttle.failure(user.principal_id, ip):
            await record_auth_event(pool, ev.LOCKOUT, user.principal_id, user.principal_id, ip)
        await record_auth_event(pool, ev.PASSWORD_FAILED, user.principal_id, user.principal_id, ip)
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
        await record_auth_event(
            conn,
            ev.PASSWORD_CHANGED,
            user.principal_id,
            user.principal_id,
            ip,
            {"sessions_revoked": revoked},
        )
    await throttle.success(user.principal_id)
    out = Response(status_code=204)
    _clear_cookie(out)
    return out
