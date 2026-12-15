import os
from collections.abc import Awaitable, Callable

import asyncpg
import redis.asyncio as aioredis
from fastapi import FastAPI
from opentelemetry import propagate
from warden_common.errors import WardenError, install_error_handlers
from warden_common.settings import CommonSettings
from warden_common.tracing import get_langfuse

from warden_api.firewall_client import FirewallClient

Check = Callable[[], Awaitable[None]]


def create_app(
    firewall_url: str | None = None,
    secret: str | None = None,
    check_postgres: Check | None = None,
    check_redis: Check | None = None,
) -> FastAPI:
    settings = CommonSettings.from_env()
    firewall = FirewallClient(
        firewall_url or os.environ.get("FIREWALL_URL", "http://firewall:8080"),
        secret if secret is not None else settings.service_secret.get_secret_value(),
    )

    async def pg_check() -> None:
        conn = await asyncpg.connect(settings.database_url, timeout=3)
        try:
            await conn.execute("SELECT 1")
        finally:
            await conn.close()

    async def redis_check() -> None:
        client = aioredis.from_url(settings.redis_url)
        try:
            await client.ping()
        finally:
            await client.aclose()

    pg = check_postgres or pg_check
    rd = check_redis or redis_check

    app = FastAPI(title="warden-api")
    install_error_handlers(app)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> dict[str, str]:
        for name, check in (("POSTGRES", pg), ("REDIS", rd)):
            try:
                await check()
            except Exception as e:
                raise WardenError(f"{name}_UNAVAILABLE", f"{name.lower()} not ready", 503) from e
        if not await firewall.ready():
            raise WardenError("FIREWALL_UNAVAILABLE", "firewall not ready", 503)
        return {"status": "ready"}

    @app.post("/v1/debug/trace")
    async def debug_trace() -> dict[str, str]:
        """M0 smoke: Langfuse trace -> firewall call carrying traceparent.

        With Langfuse disabled (no keys) the span is a no-op: trace_id is all zeros
        and no traceparent is propagated.
        """
        lf = get_langfuse()
        with lf.start_as_current_observation(name="m0-smoke") as span:
            carrier: dict[str, str] = {}
            propagate.inject(carrier)
            caller = await firewall.whoami(carrier.get("traceparent"))
            return {"trace_id": span.trace_id, "firewall_caller": caller}

    return app


app = create_app()
