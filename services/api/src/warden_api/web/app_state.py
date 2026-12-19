"""Accessors for what create_browser_app hangs on app.state."""

from typing import TYPE_CHECKING, Protocol

import asyncpg
from fastapi import Request

if TYPE_CHECKING:
    from warden_api.cache import Cache, Sealer
    from warden_api.web.app import WebSettings


async def pool_of(request: Request) -> asyncpg.Pool:
    pool: asyncpg.Pool = await request.app.state.get_pool()
    return pool


def settings_of(request: Request) -> "WebSettings":
    s: WebSettings = request.app.state.settings
    return s


class Viewer(Protocol):
    """The browser app's only way to read value content (see warden_api.content.ContentViewer)."""

    async def view(self, value_id: str, viewer: str) -> str: ...

    async def view_bytes(self, value_id: str, viewer: str) -> bytes: ...


def viewer_of(request: Request) -> Viewer | None:
    v: Viewer | None = request.app.state.viewer
    return v


def cache_of(request: Request) -> "Cache | None":
    c: Cache | None = request.app.state.cache
    return c


def sealer_of(request: Request) -> "Sealer | None":
    s: Sealer | None = request.app.state.sealer
    return s
