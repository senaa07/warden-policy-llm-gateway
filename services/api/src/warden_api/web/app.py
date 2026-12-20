"""The browser app (`/api/v1/*`, :8001): factory with the hardening middleware installed."""

import asyncio
import math
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import asyncpg
from fastapi import FastAPI
from pydantic import SecretStr

from warden_api.cache import Cache, Sealer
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
from warden_api.web.worker import WebRuns

GetPool = Callable[[], Awaitable[asyncpg.Pool]]


_HOST = re.compile(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?|\[[0-9a-f:.]+\]")


def _port_ok(u: Any) -> bool:
    try:
        port = u.port  # raises ValueError when out of range or not a number
    except ValueError:
        return False
    return port is None or port > 0


def parse_origins(raw: str) -> tuple[str, ...]:
    """WARDEN_UI_ORIGIN: comma-separated exact origins (scheme://host[:port]). Fails closed: an
    empty list, an empty entry, a malformed entry or a duplicate raises ValueError."""
    origins = tuple(part.strip() for part in raw.split(","))
    if not raw.strip():
        raise ValueError("WARDEN_UI_ORIGIN is empty: set the site origin(s) of the browser app")
    for origin in origins:
        u = urlsplit(origin)
        # exactly scheme://host[:port]: the CSRF check compares the Origin header to the string
        if (
            u.scheme not in ("http", "https")
            or not u.hostname
            or u.path
            or u.query
            or u.fragment
            or u.username is not None
            or "@" in u.netloc
            or origin.endswith(":")
            or origin != origin.lower()
            or not _HOST.fullmatch(u.hostname)
            or not _port_ok(u)
            or origin != f"{u.scheme}://{u.netloc}"
        ):
            raise ValueError(
                "WARDEN_UI_ORIGIN entries must be scheme://host[:port] (http or https, no path "
                f"or trailing slash), got {origin!r}"
            )
    if len(set(origins)) != len(origins):
        raise ValueError(f"WARDEN_UI_ORIGIN has a duplicate entry: {raw!r}")
    return origins


@dataclass(frozen=True)
class WebSettings:
    """`ui_origins` are the exact site origins the browser app serves (CSRF Origin check); there
    is no default: an app without them refuses to start."""

    ui_origins: tuple[str, ...]
    run_limit: int = 10  # WARDEN_UI_RUN_LIMIT: runs per user per window
    run_window_s: int = 600  # WARDEN_UI_RUN_WINDOW_S
    queue_max: int = 100  # WARDEN_QUEUE_MAX: runs waiting to start
    # runs in a stage at once (WARDEN_LIMIT_<STAGE>); `model` is the budget the model stages share
    stage_limits: dict[str, int] = field(
        default_factory=lambda: {"control": 8, "plan": 1, "extract": 2, "tool": 8, "model": 2}
    )
    queue_max_per_user: int = (
        10  # WARDEN_QUEUE_MAX_PER_USER: waiting runs of one user (parked count)
    )
    # WARDEN_QUEUE_IN_FLIGHT_PER_USER: runs of one user in flight at once (one user cannot fill the planner line)
    queue_in_flight_per_user: int = 4
    queue_max_wait_s: int = 3600  # WARDEN_QUEUE_MAX_WAIT_S: a run that waited longer is not started
    answer_ttl_s: int = 18000  # WARDEN_ANSWER_TTL_S: how long a saved answer lives
    answer_min_similarity: float = 0.75  # WARDEN_ANSWER_MIN_SIMILARITY: above 1 = exact match only
    langfuse_public_url: str = ""  # WARDEN_LANGFUSE_PUBLIC_URL: browser-reachable Langfuse base
    # admin health and usage: what the status page probes, and the gateway's Claude Max caps it shows
    firewall_url: str = "http://firewall:8080"
    gateway_url: str = "http://gateway:4000"
    model_serving_url: str = "http://model-serving:8090"
    mock_backend_url: str = "http://mock-backend:8100"  # WARDEN_MOCK_BACKEND_URL (demo reset)
    # DEMO_RESET_SIGNING_KEY; empty: the reset is disabled. A SecretStr, so the settings repr
    # never prints it.
    demo_reset_signing_key: SecretStr = field(default_factory=lambda: SecretStr(""))
    claude_max_calls_5h: int = 50  # WARDEN_CLAUDE_MAX_CALLS_PER_5H (the gateway's own setting)
    claude_max_tokens_day: int = 500000  # WARDEN_CLAUDE_MAX_TOKENS_PER_DAY

    def __post_init__(self) -> None:
        if (
            min(
                self.run_limit,
                self.run_window_s,
                self.queue_max,
                self.queue_max_per_user,
                self.queue_in_flight_per_user,
                self.queue_max_wait_s,
                self.answer_ttl_s,
            )
            < 1
        ):
            raise ValueError("run limit, window, concurrency and queue size must be positive")
        if not math.isfinite(self.answer_min_similarity) or self.answer_min_similarity <= 0:
            raise ValueError("answer_min_similarity must be a finite number above 0")
        # re-validate so a hand-built tuple (or a bare string) cannot weaken the check
        if not isinstance(self.ui_origins, tuple) or parse_origins(",".join(self.ui_origins)) != (
            self.ui_origins
        ):
            raise ValueError("WARDEN_UI_ORIGIN must be a non-empty tuple of exact origins")


def create_browser_app(
    get_pool: GetPool,
    redis: Any,
    firewall: Any,
    settings: WebSettings,
    run_service: WardenRuns | None = None,
    ready: asyncio.Event | None = None,
    viewer: Viewer | None = None,
    health_transport: Any = None,
    cache: Cache | None = None,
    sealer: Sealer | None = None,
    embedder: Callable[[], Any] | None = None,
) -> FastAPI:
    """`redis` is a redis.asyncio client (closed with the app), `firewall` the service-token
    FirewallClient the api already uses. With a `run_service` (the main app's WardenRuns) the app
    also starts and traces background runs. `viewer` reveals a value to its viewer (purpose view only)."""
    if run_service is not None and sealer is None:
        raise ValueError("a run service needs the sealer that seals queued questions")
    web_runs = (
        WebRuns(
            run_service,
            redis,
            sealer,  # type: ignore[arg-type]  # checked above
            cache,
            settings.answer_ttl_s,
            settings.queue_max_wait_s,
            embedder,
            settings.answer_min_similarity,
            settings.stage_limits,
            settings.queue_max,
            settings.queue_max_per_user,
            settings.queue_in_flight_per_user,
        )
        if run_service
        else None
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if web_runs is not None:
            web_runs.start(ready)  # the workers wait for the startup sweep
        yield
        if web_runs is not None:
            await web_runs.close()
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
    app.state.cache = cache  # the api's answer cache client (the main app owns and closes it)
    app.state.sealer = sealer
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
