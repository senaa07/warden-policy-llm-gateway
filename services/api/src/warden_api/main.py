import os
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

import asyncpg
import redis.asyncio as aioredis
from fastapi import FastAPI
from opentelemetry import propagate
from warden_common.errors import WardenError, install_error_handlers
from warden_common.settings import CommonSettings
from warden_common.tracing import get_langfuse

from warden_api.baseline import build_agent
from warden_api.firewall_client import FirewallClient
from warden_api.runs import BASELINE_AGENT, AgentFactory, build_router

Check = Callable[[], Awaitable[None]]


def create_app(
    firewall_url: str | None = None,
    secret: str | None = None,
    check_postgres: Check | None = None,
    check_redis: Check | None = None,
    pool: asyncpg.Pool | None = None,
    agent_factory: AgentFactory | None = None,
    baseline_agent_id: str = BASELINE_AGENT,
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

    pools: list[asyncpg.Pool] = [pool] if pool else []

    async def get_pool() -> asyncpg.Pool:
        if not pools:
            pools.append(await asyncpg.create_pool(settings.database_url, min_size=1, max_size=4))
        return pools[0]

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        if pools and pools[0] is not pool:  # only close a pool we created
            await pools[0].close()

    app = FastAPI(title="warden-api", lifespan=lifespan)
    install_error_handlers(app)
    app.include_router(
        build_router(
            secret if secret is not None else settings.service_secret.get_secret_value(),
            get_pool,
            agent_factory or build_agent,
            baseline_agent_id,
        )
    )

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
