"""The browser app (`/api/v1/*`, :8001): factory with the hardening middleware installed."""

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import asyncpg
from fastapi import FastAPI

from warden_api.web.auth_routes import router as auth_router
from warden_api.web.hardening import install_hardening

GetPool = Callable[[], Awaitable[asyncpg.Pool]]


@dataclass(frozen=True)
class WebSettings:
    """`ui_origin` is the one site origin the browser app serves (CSRF Origin check); it has no
    default: an app without it refuses to start."""

    ui_origin: str

    def __post_init__(self) -> None:
        if not self.ui_origin.strip():
            raise ValueError("WARDEN_UI_ORIGIN is empty: set the site origin of the browser app")
        u = urlsplit(self.ui_origin)
        # exactly scheme://host[:port]: the CSRF check compares the Origin header to this string
        if (
            u.scheme not in ("http", "https")
            or not u.hostname
            or u.path
            or u.query
            or u.fragment
            or u.username
            or self.ui_origin != f"{u.scheme}://{u.netloc}"
        ):
            raise ValueError(
                "WARDEN_UI_ORIGIN must be scheme://host[:port] (http or https, no path or "
                f"trailing slash), got {self.ui_origin!r}"
            )


def create_browser_app(
    get_pool: GetPool,
    redis: Any,
    firewall: Any,
    settings: WebSettings,
) -> FastAPI:
    """`redis` is a redis.asyncio client (closed with the app), `firewall` the service-token
    FirewallClient the api already uses."""

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        await redis.aclose()

    app = FastAPI(
        title="warden-api-web", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None
    )
    app.state.get_pool = get_pool
    app.state.redis = redis
    app.state.firewall = firewall
    app.state.settings = settings
    install_hardening(app)
    app.include_router(auth_router)
    return app
