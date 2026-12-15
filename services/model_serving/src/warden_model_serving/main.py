import hmac
import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Any

import asyncpg
from fastapi import Body, Depends, FastAPI, Header
from warden_common.errors import Unauthenticated, WardenError, install_error_handlers

from warden_model_serving.ollama import OllamaClient
from warden_model_serving.registry import Registry, RegistryUnavailable, from_pool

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

    holder: dict[str, Registry] = {"r": registry} if registry is not None else {}

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if registry is not None:
            yield
            return
        url = os.environ.get("WARDEN_DATABASE_URL", "")
        if not url:
            raise RuntimeError("WARDEN_DATABASE_URL must be set (fail closed)")
        pool = await asyncpg.create_pool(url, min_size=1, max_size=4)
        try:
            reg = from_pool(pool)
            holder["r"] = reg
            try:
                await reg.reload()
            except RegistryUnavailable:
                log.exception("initial registry load failed; failing closed")
            yield
        finally:
            await pool.close()

    def reg() -> Registry:
        if "r" not in holder:
            raise WardenError("REGISTRY_UNAVAILABLE", "model registry not loaded", 503)
        return holder["r"]

    app = FastAPI(title="warden-model-serving", lifespan=lifespan)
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
    async def readyz() -> dict[str, str]:
        if "r" not in holder or not holder["r"].ready:
            raise WardenError("REGISTRY_UNAVAILABLE", "model registry not loaded", 503)
        return {"status": "ready", "ollama": await ollama.version()}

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
