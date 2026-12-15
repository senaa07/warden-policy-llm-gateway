import asyncio
import contextlib
import hmac
import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Any

from fastapi import Body, Depends, FastAPI, Header
from warden_common.errors import Unauthenticated, WardenError, install_error_handlers

from warden_model_serving.ollama import OllamaClient
from warden_model_serving.refresh import ReadyState, refresh_safely, run_refresh_loop
from warden_model_serving.registry import Registry, from_url

log = logging.getLogger(__name__)


def create_app(
    ollama_url: str | None = None,
    token: str | None = None,
    registry: Registry | None = None,
) -> FastAPI:
    # Own env (not CommonSettings): LiteLLM authenticates with a static bearer, no service JWT.
    token = token if token is not None else os.environ.get("MODEL_SERVING_TOKEN", "")
    if not token:
        raise RuntimeError("MODEL_SERVING_TOKEN must be set (fail closed)")
    ollama = OllamaClient(
        ollama_url or os.environ.get("OLLAMA_BASE_URL", "http://host.lima.internal:11434")
    )
    expected = token.encode()

    async def require_token(authorization: Annotated[str | None, Header()] = None) -> None:
        scheme, _, presented = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(presented.encode(), expected):
            raise Unauthenticated()

    required_roles = {
        r.strip()
        for r in os.environ.get("MODEL_SERVING_REQUIRED_ROLES", "extractor,embedder").split(",")
        if r.strip()
    }
    interval_s = float(os.environ.get("MODEL_SERVING_REFRESH_S", "60"))

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        lazy = None
        if registry is not None:
            reg_ = registry
        else:
            url = os.environ.get("WARDEN_DATABASE_URL", "")
            if not url:
                raise RuntimeError("WARDEN_DATABASE_URL must be set (fail closed)")
            reg_, lazy = from_url(url)
        app.state.registry = reg_

        def record(s: ReadyState) -> None:
            app.state.ready_state = s

        # One refresh before serving; its failure never blocks startup (loop keeps retrying).
        record(await refresh_safely(reg_, ollama, required_roles))
        stop = asyncio.Event()
        task = asyncio.create_task(
            run_refresh_loop(reg_, ollama, required_roles, interval_s, stop, record, False)
        )
        try:
            yield
        finally:
            stop.set()
            task.cancel()  # do not wait on an in-flight warm
            with contextlib.suppress(asyncio.CancelledError):
                await task
            if lazy is not None:
                await lazy.close()

    app = FastAPI(title="warden-model-serving", lifespan=lifespan)
    if registry is not None:
        app.state.registry = registry

    def reg() -> Registry:
        r: Registry | None = getattr(app.state, "registry", None)
        if r is None or not r.ready:
            raise WardenError("REGISTRY_UNAVAILABLE", "model registry not loaded", 503)
        return r

    install_error_handlers(app)

    def _gate(body: dict[str, Any]) -> dict[str, Any]:
        tag = body.get("model")
        if not isinstance(tag, str):
            raise WardenError("MODEL_NOT_APPROVED", "model is not approved", 403)
        model = reg().resolve(tag)
        return {**body, "model": model.model_tag}

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> dict[str, Any]:
        state: ReadyState | None = getattr(app.state, "ready_state", None)
        if state is None:
            raise WardenError("MODELS_NOT_READY", "models not checked yet", 503)
        if not state.ok:
            raise WardenError("MODELS_NOT_READY", "; ".join(state.reasons), 503)
        return {"status": "ready", "loaded": sorted(state.loaded)}

    @app.post("/v1/chat/completions", dependencies=[Depends(require_token)])
    async def chat(body: Annotated[dict[str, Any], Body()]) -> dict[str, Any]:
        if body.get("stream"):
            raise WardenError("STREAMING_NOT_SUPPORTED", "streaming is not supported in M0", 400)
        return await ollama.chat(_gate(body))

    @app.post("/v1/embeddings", dependencies=[Depends(require_token)])
    async def embeddings(body: Annotated[dict[str, Any], Body()]) -> dict[str, Any]:
        return await ollama.embeddings(_gate(body))

    return app


app = create_app()
