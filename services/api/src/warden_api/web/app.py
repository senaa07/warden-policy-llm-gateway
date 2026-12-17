"""The browser app (`/api/v1/*`, :8001): factory with the hardening middleware installed."""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import asyncpg
from fastapi import FastAPI

from warden_api.runs import WardenRuns
from warden_api.web.admin_ops import router as admin_ops_router
from warden_api.web.admin_platform import router as admin_platform_router
from warden_api.web.admin_users import router as admin_users_router
from warden_api.web.app_state import Viewer
from warden_api.web.approvals_routes import router as approvals_router
from warden_api.web.auth_routes import router as auth_router
from warden_api.web.hardening import install_hardening
from warden_api.web.runs_routes import router as runs_router
from warden_api.web.sse import StreamCounter
from warden_api.web.sse import router as sse_router
from warden_api.web.views import router as views_router
from warden_api.web.worker import RunWorker, WebRuns

GetPool = Callable[[], Awaitable[asyncpg.Pool]]


@dataclass(frozen=True)
class WebSettings:
    """`ui_origin` is the one site origin the browser app serves (CSRF Origin check); it has no
    default: an app without it refuses to start."""

    ui_origin: str
    run_limit: int = 10  # WARDEN_UI_RUN_LIMIT: runs per user per window
    run_window_s: int = 600  # WARDEN_UI_RUN_WINDOW_S
    run_concurrency: int = 4  # runs executing at once in this process
    langfuse_public_url: str = ""  # WARDEN_LANGFUSE_PUBLIC_URL: browser-reachable Langfuse base
    # admin health and usage: what the status page probes, and the gateway's Claude Max caps it shows
    firewall_url: str = "http://firewall:8080"
    gateway_url: str = "http://gateway:4000"
    model_serving_url: str = "http://model-serving:8090"
    claude_max_calls_5h: int = 50  # WARDEN_CLAUDE_MAX_CALLS_PER_5H (the gateway's own setting)
    claude_max_tokens_day: int = 500000  # WARDEN_CLAUDE_MAX_TOKENS_PER_DAY

    def __post_init__(self) -> None:
        if min(self.run_limit, self.run_window_s, self.run_concurrency) < 1:
            raise ValueError("run limit, window and concurrency must be positive")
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
    run_service: WardenRuns | None = None,
    ready: asyncio.Event | None = None,
    viewer: Viewer | None = None,
    health_transport: Any = None,
) -> FastAPI:
    """`redis` is a redis.asyncio client (closed with the app), `firewall` the service-token
    FirewallClient the api already uses. With a `run_service` (the main app's WardenRuns) the app
    also starts and traces background runs. `viewer` reveals a value to its viewer (purpose view only)."""
    web_runs = WebRuns(run_service, RunWorker(settings.run_concurrency)) if run_service else None

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        if web_runs is not None:
            await web_runs.worker.close()
        await redis.aclose()

    app = FastAPI(
        title="warden-api-web", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None
    )
    app.state.get_pool = get_pool
    app.state.redis = redis
    app.state.firewall = firewall
    app.state.settings = settings
    app.state.web_runs = web_runs
    app.state.streams = StreamCounter()
    app.state.viewer = viewer
    app.state.health_transport = health_transport  # tests only: fakes the probed services
    app.state.ready = ready  # runs are refused (503 STARTING) until the main app's sweep is done
    install_hardening(app)
    app.include_router(auth_router)
    app.include_router(sse_router)
    app.include_router(views_router)
    app.include_router(approvals_router)
    app.include_router(admin_users_router)
    app.include_router(admin_ops_router)
    app.include_router(admin_platform_router)
    if web_runs is not None:
        app.include_router(runs_router)
    return app
