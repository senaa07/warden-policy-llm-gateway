"""Auth dependencies for the browser app: session, CSRF, roles."""

import hmac
from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Depends, Request
from warden_common.errors import WardenError

from warden_api.web.app_state import pool_of, settings_of
from warden_api.web.sessions import (
    COOKIE,
    SessionUser,
    csrf_token_for,
    hash_session_id,
    touch_session,
)

_SAFE = {"GET", "HEAD", "OPTIONS"}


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
