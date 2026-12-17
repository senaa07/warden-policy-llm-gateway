"""Accessors for what create_browser_app hangs on app.state."""

from typing import TYPE_CHECKING

import asyncpg
from fastapi import Request

if TYPE_CHECKING:
    from warden_api.web.app import WebSettings


async def pool_of(request: Request) -> asyncpg.Pool:
    pool: asyncpg.Pool = await request.app.state.get_pool()
    return pool


def settings_of(request: Request) -> "WebSettings":
    s: WebSettings = request.app.state.settings
    return s
