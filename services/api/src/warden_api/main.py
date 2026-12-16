import functools
import logging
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
from warden_api.catalog import load_catalog
from warden_api.firewall_client import FirewallClient
from warden_api.gateway_chat import embed as gateway_embed
from warden_api.runs import BASELINE_AGENT, AgentFactory, build_router
from warden_api.skills import Embed, Skill, SkillIndex, build_index, check_skills, load_skills

log = logging.getLogger(__name__)
Check = Callable[[], Awaitable[None]]
SkillsCheck = Callable[[list[Skill]], Awaitable[None]]


def gateway_embedder() -> Embed | None:
    """The gateway `embedder` key (local model); None (logged) when the key is not set."""
    key = os.environ.get("LITELLM_KEY_EMBEDDER", "")
    if not key:
        log.error("LITELLM_KEY_EMBEDDER is not set (make bootstrap-gateway)")
        return None
    return functools.partial(
        gateway_embed, os.environ.get("GATEWAY_URL", "http://gateway:4000"), key
    )


def create_app(
    firewall_url: str | None = None,
    secret: str | None = None,
    check_postgres: Check | None = None,
    check_redis: Check | None = None,
    pool: asyncpg.Pool | None = None,
    agent_factory: AgentFactory | None = None,
    baseline_agent_id: str = BASELINE_AGENT,
    check_skills_fn: SkillsCheck | None = None,
    embedder: Embed | None = None,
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

    skills: list[Skill] = []
    skills_error: list[WardenError] = []  # a skill file that does not parse: never ready
    try:
        skills = load_skills()
    except WardenError as e:
        skills_error.append(e)
    skills_ok: list[bool] = []  # cached once every skill tool is approved

    async def skills_check(loaded: list[Skill]) -> None:
        check_skills(loaded, await load_catalog(await get_pool()))

    skills_fn = check_skills_fn or skills_check

    @asynccontextmanager
    async def lifespan(app_: FastAPI) -> AsyncIterator[None]:
        # descriptions are embedded once; an embedder that is down leaves keyword-only selection
        app_.state.skill_index = await build_index(
            skills, embedder if embedder is not None else gateway_embedder()
        )
        yield
        if pools and pools[0] is not pool:  # only close a pool we created
            await pools[0].close()

    app = FastAPI(title="warden-api", lifespan=lifespan)
    app.state.skills = skills
    app.state.skill_index = SkillIndex(skills)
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
        if skills_error:
            raise skills_error[0]
        if not skills_ok:  # the catalog is the source of truth: re-checked until it passes once
            try:
                await skills_fn(skills)
            except WardenError as e:
                raise WardenError("SKILLS_INVALID", e.message, 503) from e
            except Exception as e:
                raise WardenError(
                    "SKILLS_INVALID", "skills could not be checked against the catalog", 503
                ) from e
            skills_ok.append(True)
        # degraded, not failed: without vectors a query without a trigger ends NO_SKILL_MATCH
        fallback = "on" if app.state.skill_index.vectors is not None else "off"
        return {"status": "ready", "skill_fallback": fallback}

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
