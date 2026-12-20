"""Auth dependencies for the browser app: session, CSRF, roles."""

import hmac
from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Depends, Request
from warden_common.errors import WardenError

from warden_api.web.app_state import pool_of, settings_of
from warden_api.web.session_cache import SESSION_TOPICS, auth_cache
from warden_api.web.sessions import (
    COOKIE,
    SessionUser,
    csrf_token_for,
    hash_session_id,
    touch_session,
)

_SAFE = {"GET", "HEAD", "OPTIONS"}
_CACHED_METHODS = {"GET", "HEAD"}


def session_invalid() -> WardenError:
    return WardenError("SESSION_INVALID", "not logged in or session expired", 401)


def csrf_failed(why: str) -> WardenError:
    return WardenError("CSRF_FAILED", why, 403)


def check_same_origin(request: Request) -> None:
    """Origin must equal one configured site origin exactly; Sec-Fetch-Site, when sent,
    same-origin."""
    if request.headers.get("origin") not in settings_of(request).ui_origins:
        raise csrf_failed("origin not allowed")
    site = request.headers.get("sec-fetch-site")
    if site is not None and site != "same-origin":
        raise csrf_failed("cross-site request refused")


async def current_user(request: Request) -> SessionUser:
    raw = request.cookies.get(COOKIE)
    if not raw:
        raise session_invalid()
    user = await touch_session(await pool_of(request), hash_session_id(raw))
    if user is None:
        raise session_invalid()
    return user


async def cached_user(request: Request) -> SessionUser:
    """`current_user`, but a GET or HEAD may be answered from the session cache (spec 7). This is the
    ONLY place that decides it, and it is opt-in: `current_user` (and so `csrf_checked` and
    `require_role`) always runs `touch_session`. Use it only on a read route that never authorises
    by `user.roles`: admin, approver and role-checking routes, and every write, stay on
    `current_user`. A hit does not touch `last_seen_at`; an entry lives at most 60 s, so the
    next request after that does, and the idle limit (30 min) is never reached by an active user."""
    ac = auth_cache(request)
    raw = request.cookies.get(COOKIE)
    if ac is None or not raw or request.method not in _CACHED_METHODS:
        return await current_user(request)
    sh = hash_session_id(raw)
    if (user := await ac.session(sh)) is not None:
        return user
    snap = await ac.snapshot(SESSION_TOPICS)  # BEFORE the Postgres read: a change during it wins
    user = await touch_session(await pool_of(request), sh)
    if user is None:
        raise session_invalid()
    await ac.save_session(snap, user)
    return user


async def csrf_checked(
    request: Request, user: Annotated[SessionUser, Depends(current_user)]
) -> SessionUser:
    """Every non-GET: same-origin plus the X-CSRF-Token of this session."""
    if request.method in _SAFE:
        return user
    check_same_origin(request)
    token = request.headers.get("x-csrf-token", "")
    expected = csrf_token_for(request.cookies[COOKIE])  # current_user saw the cookie
    if not token or not hmac.compare_digest(token.encode(), expected.encode()):
        raise csrf_failed("missing or wrong CSRF token")
    return user


def require_role(role: str) -> Callable[..., Awaitable[SessionUser]]:
    """Literal role check (no hierarchy); also CSRF-checks non-GET requests."""

    async def dep(user: Annotated[SessionUser, Depends(csrf_checked)]) -> SessionUser:
        if role not in user.roles:
            raise WardenError("ROLE_REQUIRED", f"role {role} required", 403)
        return user

    return dep
