"""Serve the service-token app on :8000 and the browser app on :8001 in one event loop.

`python -m warden_api.serve`. :8001 stays on the core network (not published, not in the edge
relay). Without WARDEN_UI_ORIGIN the process refuses to start.
"""

import asyncio
import contextlib
import logging
import os
import signal
import sys
from collections.abc import Generator
from typing import Any

import redis.asyncio as aioredis
import uvicorn
from fastapi import FastAPI

from warden_api.web.app import WebSettings, create_browser_app

log = logging.getLogger(__name__)


class _Server(uvicorn.Server):
    """uvicorn installs signal handlers per server; with two in one loop the second would steal
    them, so serve() installs one handler for both."""

    @contextlib.contextmanager
    def capture_signals(self) -> Generator[None, None, None]:
        yield


def build_browser_app(main_app: FastAPI) -> FastAPI:
    """Raises ValueError when WARDEN_UI_ORIGIN is empty."""
    settings = WebSettings(ui_origin=os.environ.get("WARDEN_UI_ORIGIN", ""))
    common = main_app.state.settings
    return create_browser_app(
        main_app.state.get_pool,
        aioredis.from_url(common.redis_url),
        main_app.state.firewall,
        settings,
    )


async def serve(main_app: FastAPI, web_app: FastAPI) -> None:
    servers = [
        _Server(uvicorn.Config(main_app, host="0.0.0.0", port=8000, log_level="info")),
        _Server(uvicorn.Config(web_app, host="0.0.0.0", port=8001, log_level="info")),
    ]

    def stop() -> None:
        for s in servers:
            s.should_exit = True

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop)
    tasks: list[asyncio.Task[Any]] = [asyncio.create_task(s.serve()) for s in servers]
    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    stop()  # one server ended (crash or signal): take the other down too
    await asyncio.gather(*tasks)


def main() -> None:
    from warden_api.main import app as main_app

    try:
        web_app = build_browser_app(main_app)
    except ValueError as e:
        print(f"refusing to start the browser app: {e}", file=sys.stderr)
        sys.exit(2)
    asyncio.run(serve(main_app, web_app))


if __name__ == "__main__":
    main()
