import asyncio
import functools
import logging
import os
from collections.abc import AsyncIterator, Awaitable, Callable, Collection
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any

import asyncpg
from fastapi import FastAPI
from langgraph.checkpoint.base import BaseCheckpointSaver
from opentelemetry import propagate
from warden_common.errors import WardenError, install_error_handlers
from warden_common.settings import CommonSettings
from warden_common.tracing import get_langfuse

from warden_api.approval_watch import ApprovalWatcher, fail_orphans, poll_seconds
from warden_api.baseline import build_agent
from warden_api.cache import Cache, OutboxWorker, Sealer, main_redis
from warden_api.catalog import load_catalog
from warden_api.content import ContentClient, ContentViewer
from warden_api.firewall_client import FirewallClient
from warden_api.gateway_chat import embed as gateway_embed
from warden_api.graph import PlanFn, build_graph, postgres_checkpointer
from warden_api.rag_defs import serve_defs, stop_defs
from warden_api.rag_search import PoolRagSearch
from warden_api.runs import BASELINE_AGENT, AgentFactory, WardenRuns, build_router
from warden_api.runtime import Extractor, Runtime, make_deps
from warden_api.skills import (
    Embed,
    Selection,
    Skill,
    SkillIndex,
    build_index,
    check_skills,
    load_skills,
    select_skills,
)
from warden_api.web.notices import ApprovalNotices
from warden_api.web.run_events import RunEvents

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
    plan_fn: PlanFn | None = None,
    checkpointer: BaseCheckpointSaver[Any] | None = None,
    firewall: FirewallClient | None = None,
    runtime: Runtime | None = None,
    extractor: Extractor | None = None,
    approval_poll_seconds: float | None = None,
    cache: Cache | None = None,
) -> FastAPI:
    settings = CommonSettings.from_env()
    fw_url = firewall_url or os.environ.get("FIREWALL_URL", "http://firewall:8080")
    svc_secret = secret if secret is not None else settings.service_secret.get_secret_value()
    firewall = firewall or FirewallClient(fw_url, svc_secret)
    # Tokens coming in on :8000 are the cli's (its own key); the api's own key signs only outbound.
    # No fallback to the api's own key: an unset CLI key refuses to start, and so does one equal to it.
    inbound_secret = (
        secret if secret is not None else os.environ.get("WARDEN_SERVICE_SECRET_CLI", "")
    )
    if not inbound_secret:
        raise RuntimeError("WARDEN_SERVICE_SECRET_CLI is required (the key the cli signs with)")
    if secret is None and inbound_secret == svc_secret:
        raise RuntimeError("WARDEN_SERVICE_SECRET_CLI must differ from the api's own key")

    async def pg_check() -> None:
        conn = await asyncpg.connect(settings.database_url, timeout=3)
        try:
            await conn.execute("SELECT 1")
        finally:
            await conn.close()

    async def redis_check() -> None:
        client = main_redis(settings.redis_url)
        try:
            await client.ping()
        finally:
            await client.aclose()

    pg = check_postgres or pg_check
    rd = check_redis or redis_check

    pools: list[asyncpg.Pool] = [pool] if pool else []
    # Answer cache (cache-redis): an empty CACHE_REDIS_URL turns it off, every lookup is then a miss.
    cache = (
        cache
        if cache is not None
        else Cache(
            os.environ.get("CACHE_REDIS_URL", ""), os.environ.get("CACHE_REDIS_PASSWORD", "")
        )
    )
    sealer = Sealer(svc_secret)
    outbox = OutboxWorker(settings.database_url, cache)  # its own Postgres connection, not the pool

    async def get_pool() -> asyncpg.Pool:
        if not pools:
            # Run workers hold a connection only per statement (no nested acquire anywhere), so
            # there is no deadlock, but each worker plus requests, streams and the watcher queue on
            # it: room for every worker beyond the 4 the pool had with the default of 4 workers.
            size = 4 + int(os.environ.get("WARDEN_RUN_WORKERS") or 4)
            pools.append(
                await asyncpg.create_pool(settings.database_url, min_size=1, max_size=size)
            )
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

    async def ensure_skills() -> None:
        """Skills parse and every skill tool is approved: required for readiness AND for every
        warden run (fail closed, 503 SKILLS_INVALID), not only at /readyz. The catalog check is
        cached once it passes; a tool quarantined later drops out per run in select_skills (the
        approved-tools intersection), so the cache cannot offer an unapproved tool."""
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

    embed_box: list[Embed | None] = []

    def embed_fn() -> Embed | None:
        if not embed_box:
            embed_box.append(embedder if embedder is not None else gateway_embedder())
        return embed_box[0]

    watcher = ApprovalWatcher(
        get_pool, approval_poll_seconds if approval_poll_seconds is not None else poll_seconds()
    )
    stack = AsyncExitStack()  # the run graph's checkpointer connection, closed at shutdown
    runtime_box: list[Runtime] = [runtime] if runtime else []  # tests inject a ready runtime
    runtime_lock = asyncio.Lock()

    async def select_fn(
        query: str, capability: Collection[str], approved: Collection[str]
    ) -> Selection:
        return await select_skills(query, app.state.skill_index, capability, approved, embed_fn())

    events_box: list[RunEvents] = []

    async def get_events() -> RunEvents:
        """The web run trace writer: the app's pool plus a Redis client of its own."""
        if not events_box:
            events_box.append(RunEvents(await get_pool(), main_redis(settings.redis_url)))
        return events_box[0]

    async def get_runtime() -> Runtime:
        async with runtime_lock:
            if not runtime_box:
                saver: BaseCheckpointSaver[Any] = (
                    checkpointer
                    if checkpointer is not None
                    else await stack.enter_async_context(
                        postgres_checkpointer(settings.database_url)
                    )
                )
                deps = make_deps(
                    firewall=firewall,
                    firewall_url=fw_url,
                    secret=svc_secret,
                    pool=await get_pool(),
                    skills={k.name: k for k in skills},
                    select_fn=select_fn,
                    plan_fn=plan_fn,
                    extractor=extractor,
                    rag=PoolRagSearch(await get_pool(), embed_fn),
                )
                deps.events = await get_events()
                deps.cache = cache
                deps.sealer = sealer
                deps.notify = ApprovalNotices(deps.events.redis).approval_requested
                runtime_box.append(Runtime(build_graph(deps, saver), deps))
            return runtime_box[0]

    started = asyncio.Event()  # set once the startup orphan sweep is done

    @asynccontextmanager
    async def lifespan(app_: FastAPI) -> AsyncIterator[None]:
        # descriptions are embedded once; an embedder that is down leaves keyword-only selection
        app_.state.skill_index = await build_index(skills, embed_fn())
        try:  # runs of a previous process: paused ones survive, mid-step ones are failed
            kept: dict[str, str] = {}

            async def paused(run_id: str) -> str | None:
                """The approval the run's checkpoint waits on; any doubt means not paused."""
                try:
                    rt = await get_runtime()
                    snap = await rt.graph.aget_state({"configurable": {"thread_id": run_id}})
                    waiting = [i.value for t in snap.tasks for i in t.interrupts]
                    if tuple(snap.next) != ("approve",) or len(waiting) != 1:
                        return None
                    approval = str(waiting[0].get("approval_id") or "")
                except Exception as e:  # noqa: BLE001 - fail closed: the run is ended
                    log.warning("checkpoint of %s unreadable: %s", run_id, type(e).__name__)
                    return None
                if approval:
                    kept[run_id] = approval
                return approval or None

            try:
                trace: RunEvents | None = await get_events()
            except Exception as e:  # noqa: BLE001 - no trace writer: the sweep still runs
                log.error("run trace unavailable at startup: %s", type(e).__name__)
                trace = None
            n = await fail_orphans(await get_pool(), firewall.end_run, trace, paused)
            if n:
                log.warning("ended %d warden runs left open by a previous process", n)
            for run_id, approval_id in kept.items():  # the watcher resumes them once decided
                watcher.start(run_id, approval_id, run_service.resume_run)
            if kept:
                log.info("re-armed the approval watcher for %d paused runs", len(kept))
        except Exception as e:  # noqa: BLE001 - never block startup; they stay as they are
            log.error("orphan sweep failed: %s", type(e).__name__)
        finally:
            started.set()  # the browser app may start runs now: the sweep can no longer hit them
        if pool is None:  # a caller-supplied pool means a test double: no worker connection
            outbox.start()  # also with caching off: it then only empties cache_outbox
        defs = None
        port = os.environ.get("WARDEN_RAG_DEFS_PORT", "")
        if port:  # list-only MCP definitions of rag.search for the firewall registry (core only)
            defs = await serve_defs(int(port))
        yield
        if defs is not None:
            await stop_defs(*defs)
        await watcher.close()
        await outbox.close()
        await cache.close()
        await stack.aclose()
        if events_box:
            await events_box[0].close()
        if pools and pools[0] is not pool:  # only close a pool we created
            await pools[0].close()

    app = FastAPI(title="warden-api", lifespan=lifespan)
    app.state.skills = skills
    app.state.watcher = watcher
    app.state.get_pool = get_pool  # shared with the browser app (warden_api.serve)
    app.state.firewall = firewall
    app.state.viewer = ContentViewer(ContentClient(fw_url, svc_secret))  # browser app: view only
    app.state.settings = settings
    app.state.cache = cache  # shared with the browser app (warden_api.serve)
    app.state.sealer = sealer
    app.state.embedder = embed_fn  # shared with the browser app: reworded saved answers
    app.state.skill_index = SkillIndex(skills)
    install_error_handlers(app)
    run_service = WardenRuns(get_pool, get_runtime, ensure_skills, baseline_agent_id, watcher)
    app.state.started = started
    app.state.run_service = run_service  # shared with the browser app (warden_api.serve)
    app.include_router(
        build_router(
            inbound_secret,
            get_pool,
            agent_factory or build_agent,
            baseline_agent_id,
            get_runtime,
            ensure_skills,
            watcher,
            run_service,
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
        await ensure_skills()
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
