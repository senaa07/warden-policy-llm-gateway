"""Serve the service-token app on :8000 and the browser app on :8001 in one event loop.

`python -m warden_api.serve`. :8001 stays on the core network (not published, not in the edge
relay). Without a valid WARDEN_UI_ORIGIN the process refuses to start. :8001 binds to
WARDEN_WEB_BIND_HOST (the api's core address) only: the api is also on toolnet.
"""

import asyncio
import contextlib
import ipaddress
import logging
import math
import os
import signal
import sys
from collections.abc import Generator
from typing import Any

import uvicorn
from fastapi import FastAPI
from pydantic import SecretStr

from warden_api.cache import main_redis
from warden_api.firewall_client import close_clients
from warden_api.web.app import WebSettings, create_browser_app, parse_origins

log = logging.getLogger(__name__)


class _Server(uvicorn.Server):
    """uvicorn installs signal handlers per server; with two in one loop the second would steal
    them, so serve() installs one handler for both."""

    @contextlib.contextmanager
    def capture_signals(self) -> Generator[None, None, None]:
        yield


def web_bind_host() -> str:
    """The address :8001 binds to: the api's core address (compose sets it), never 0.0.0.0 (the api
    is also on toolnet). Default loopback; ValueError when it is not an IP address."""
    host = os.environ.get("WARDEN_WEB_BIND_HOST", "127.0.0.1")
    ipaddress.ip_address(host)  # ValueError names the bad value
    if ipaddress.ip_address(host).is_unspecified:
        raise ValueError("WARDEN_WEB_BIND_HOST must be the core address, not 0.0.0.0")
    return host


def _int_env(name: str, default: int) -> int:
    """A positive integer from the environment; ValueError names the variable."""
    raw = os.environ.get(name, "")
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if value < 1:
        raise ValueError(f"{name} must be a positive integer, got {raw!r}")
    return value


def _similarity_env(name: str, default: float) -> float:
    """A finite number above 0 (above 1 turns reworded-question matching off); else ValueError."""
    raw = os.environ.get(name, "")
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        value = 0.0
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a number above 0, got {raw!r}")
    return value


def build_browser_app(main_app: FastAPI) -> FastAPI:
    """Raises ValueError when WARDEN_UI_ORIGIN is empty or malformed."""
    settings = WebSettings(
        ui_origins=parse_origins(os.environ.get("WARDEN_UI_ORIGIN", "")),
        run_limit=_int_env("WARDEN_UI_RUN_LIMIT", 10),
        run_window_s=_int_env("WARDEN_UI_RUN_WINDOW_S", 600),
        stage_limits={
            "control": _int_env("WARDEN_LIMIT_CONTROL", 5),
            "plan": _int_env("WARDEN_LIMIT_PLAN", 1),
            "extract": _int_env("WARDEN_LIMIT_EXTRACT", 2),
            "tool": _int_env("WARDEN_LIMIT_TOOL", 7),
            "model": _int_env("WARDEN_LIMIT_MODEL", 1),
        },
        queue_max=_int_env("WARDEN_QUEUE_MAX", 100),
        queue_max_per_user=_int_env("WARDEN_QUEUE_MAX_PER_USER", 10),
        queue_in_flight_per_user=_int_env("WARDEN_QUEUE_IN_FLIGHT_PER_USER", 4),
        queue_max_wait_s=_int_env("WARDEN_QUEUE_MAX_WAIT_S", 3600),
        answer_ttl_s=_int_env("WARDEN_ANSWER_TTL_S", 18000),
        answer_min_similarity=_similarity_env("WARDEN_ANSWER_MIN_SIMILARITY", 0.75),
        langfuse_public_url=os.environ.get("WARDEN_LANGFUSE_PUBLIC_URL", "").rstrip("/"),
        firewall_url=os.environ.get("FIREWALL_URL", "http://firewall:8080").rstrip("/"),
        gateway_url=os.environ.get("GATEWAY_URL", "http://gateway:4000").rstrip("/"),
        model_serving_url=os.environ.get("MODEL_SERVING_URL", "http://model-serving:8090").rstrip(
            "/"
        ),
        mock_backend_url=os.environ.get(
            "WARDEN_MOCK_BACKEND_URL", "http://mock-backend:8100"
        ).rstrip("/"),
        demo_reset_signing_key=SecretStr(os.environ.get("DEMO_RESET_SIGNING_KEY", "")),
        claude_max_calls_5h=_int_env("WARDEN_CLAUDE_MAX_CALLS_PER_5H", 50),
        claude_max_tokens_day=_int_env("WARDEN_CLAUDE_MAX_TOKENS_PER_DAY", 500000),
    )
    common = main_app.state.settings
    return create_browser_app(
        main_app.state.get_pool,
        main_redis(common.redis_url),
        main_app.state.firewall,
        settings,
        main_app.state.run_service,
        main_app.state.started,
        main_app.state.viewer,
        cache=main_app.state.cache,
        sealer=main_app.state.sealer,
        embedder=main_app.state.embedder,
    )


def build_servers(main_app: FastAPI, web_app: FastAPI, web_host: str) -> list[_Server]:
    return [
        _Server(uvicorn.Config(main_app, host="0.0.0.0", port=8000, log_level="info")),
        _Server(uvicorn.Config(web_app, host=web_host, port=8001, log_level="info")),
    ]


async def serve(main_app: FastAPI, web_app: FastAPI, web_host: str) -> None:
    servers = build_servers(main_app, web_app, web_host)

    def stop() -> None:
        for s in servers:
            s.should_exit = True

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop)
    tasks: list[asyncio.Task[Any]] = [asyncio.create_task(s.serve()) for s in servers]
    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    stop()  # one server ended (crash or signal): take the other down too
    try:
        await asyncio.gather(*tasks)
    finally:
        await close_clients()  # only now: neither app (nor its worker) sends anything more


def main() -> None:
    from warden_api.main import app as main_app

    try:
        web_host = web_bind_host()
        web_app = build_browser_app(main_app)
    except ValueError as e:
        print(f"refusing to start the browser app: {e}", file=sys.stderr)
        sys.exit(2)
    asyncio.run(serve(main_app, web_app, web_host))


if __name__ == "__main__":
    main()
