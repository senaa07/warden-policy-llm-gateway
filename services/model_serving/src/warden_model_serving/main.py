import hmac
import os
from typing import Annotated, Any

from fastapi import Body, Depends, FastAPI, Header
from warden_common.errors import Unauthenticated, WardenError, install_error_handlers

from warden_model_serving.ollama import OllamaClient


def create_app(ollama_url: str | None = None, token: str | None = None) -> FastAPI:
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

    app = FastAPI(title="warden-model-serving")
    install_error_handlers(app)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> dict[str, str]:
        return {"status": "ready", "ollama": await ollama.version()}

    @app.post("/v1/chat/completions", dependencies=[Depends(require_token)])
    async def chat(body: Annotated[dict[str, Any], Body()]) -> dict[str, Any]:
        if body.get("stream"):
            raise WardenError("STREAMING_NOT_SUPPORTED", "streaming is not supported in M0", 400)
        # M0.5: approved-model registry check goes here.
        return await ollama.chat(body)

    @app.post("/v1/embeddings", dependencies=[Depends(require_token)])
    async def embeddings(body: Annotated[dict[str, Any], Body()]) -> dict[str, Any]:
        # M0.5: approved-model registry check goes here.
        return await ollama.embeddings(body)

    return app


app = create_app()
