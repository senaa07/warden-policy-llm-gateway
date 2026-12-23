import asyncio
import contextlib
import hmac
import logging
import os
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager
from typing import Annotated, Any

from fastapi import Body, Depends, FastAPI, Header, Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from starlette.responses import JSONResponse
from warden_common.errors import Unauthenticated, WardenError, install_error_handlers
from warden_common.tracing import LangfuseSettings, observation, parse_traceparent

from warden_model_serving.limiter import ModelBusy, ModelLimiter
from warden_model_serving.metrics import Metrics
from warden_model_serving.ollama import OllamaClient
from warden_model_serving.refresh import ReadyState, refresh_safely, run_refresh_loop
from warden_model_serving.registry import Registry, ServedModel, from_url

log = logging.getLogger(__name__)
SERVED_MODEL_HEADER = "x-warden-served-model"  # the approved model tag that answered


@contextlib.contextmanager
def _span(name: str, traceparent: str | None = None) -> Iterator[Any]:
    """Langfuse span, or None when LANGFUSE_* env is empty (tracing off). With a valid W3C
    traceparent (the gateway's generation) it joins that trace as a child instead of starting one."""
    if not LangfuseSettings().configured:
        yield None
        return
    ids = parse_traceparent(traceparent)
    trace_id, parent = ids if ids else (None, None)
    with observation(name, trace_id=trace_id, parent_span_id=parent) as span:  # class-only errors
        yield span


def create_app(
    ollama_url: str | None = None,
    token: str | None = None,
    registry: Registry | None = None,
) -> FastAPI:
    # Own env (not CommonSettings): LiteLLM authenticates with a static bearer, no service JWT.
    token = token if token is not None else os.environ.get("MODEL_SERVING_TOKEN", "")
    if not token:
        raise RuntimeError("MODEL_SERVING_TOKEN must be set (fail closed)")
    ollama = OllamaClient(ollama_url or os.environ.get("OLLAMA_BASE_URL", "http://edge:11434"))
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
    metrics = Metrics()
    limiter = ModelLimiter(
        int(os.environ.get("MODEL_SERVING_QUEUE_MAX", "16")),
        float(os.environ.get("MODEL_SERVING_QUEUE_TIMEOUT_S", "30")),
        metrics,
        # unset = off. Only for `make capacity`: raises the per-model cap above the approved value.
        int(os.environ.get("MODEL_SERVING_MEASURE_CONCURRENCY", "0") or 0),
    )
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
            reg_, lazy = from_url(url, os.environ.get("WARDEN_LOCAL_MODEL", ""))
        app.state.registry = reg_

        def record(s: ReadyState) -> None:
            app.state.ready_state = s

        # One refresh before serving; its failure never blocks startup (loop keeps retrying).
        record(await refresh_safely(reg_, ollama, required_roles, metrics))
        stop = asyncio.Event()
        task = asyncio.create_task(
            run_refresh_loop(reg_, ollama, required_roles, interval_s, stop, record, False, metrics)
        )
        try:
            yield
        finally:
            stop.set()
            task.cancel()  # do not wait on an in-flight warm
            with contextlib.suppress(asyncio.CancelledError):
                await task
            await ollama.aclose()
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

    @app.exception_handler(ModelBusy)
    async def busy(_: Request, exc: Exception) -> JSONResponse:
        assert isinstance(exc, ModelBusy)
        return JSONResponse(
            {"code": exc.code, "message": exc.message},
            status_code=exc.status,
            headers={"Retry-After": "1"},
        )

    def _gate(endpoint: str, body: dict[str, Any]) -> tuple[ServedModel, str, dict[str, Any]]:
        role = body.get("model")
        if not isinstance(role, str):
            raise WardenError("MODEL_NOT_APPROVED", "model must be a role name", 403)
        if (role == "embedder") != (endpoint == "embeddings"):
            raise WardenError("MODEL_NOT_APPROVED", f"role {role} is not served on {endpoint}", 403)
        model = reg().resolve_role(role)
        return model, role, {**body, "model": model.model_tag}

    async def _serve(
        request: Request,
        endpoint: str,
        body: dict[str, Any],
        call: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]],
        response: Response,
    ) -> dict[str, Any]:
        model, role, upstream = _gate(
            endpoint, body
        )  # unapproved/quarantined: no metrics, no Ollama call
        code = 200
        usage: dict[str, Any] = {}
        queue_s = 0.0
        t0 = time.monotonic()
        # the gateway logs the generation under the real model name from this header
        response.headers[SERVED_MODEL_HEADER] = model.model_tag
        with _span(
            f"model-serving · {endpoint} ({role})", request.headers.get("traceparent")
        ) as span:
            try:
                # the firewall holds a tool call open for the classifier's label: it goes first
                async with limiter.slot(model, urgent=role == "classifier") as queue_s:
                    metrics.queue_wait.labels(model.id).observe(queue_s)
                    if await request.is_disconnected():  # gone while queued: skip the call
                        raise WardenError("CLIENT_DISCONNECTED", "client disconnected", 499)
                    t_run = time.monotonic()
                    result = await call(upstream)
                    run_s = time.monotonic() - t_run
                u = result.get("usage")
                usage = u if isinstance(u, dict) else {}
                pt = usage.get("prompt_tokens")
                if endpoint == "chat" and isinstance(pt, int):
                    # Ollama silently truncates over-long prompts to its loaded context window:
                    # prompt_tokens == context_length means the model never saw the whole prompt.
                    ctx = await ollama.context_length(model.model_tag)
                    if ctx is None:
                        log.warning(
                            "truncation guard skipped for %s: context_length unknown",
                            model.model_tag,
                        )
                    elif pt >= ctx:
                        raise WardenError(
                            "PROMPT_TRUNCATED",
                            f"prompt exceeds the model context window ({ctx} tokens)",
                            422,
                        )
                ct = usage.get("completion_tokens")
                if endpoint == "chat" and isinstance(ct, int) and ct > 0 and run_s > 0:
                    metrics.tps.labels(model.id).observe(ct / run_s)
                return result
            except WardenError as e:
                code = e.status
                raise
            except asyncio.CancelledError:
                code = 499  # client disconnected
                raise
            except BaseException:
                code = 500
                raise
            finally:
                dur = time.monotonic() - t0
                metrics.requests.labels(model.id, endpoint, str(code)).inc()
                metrics.seconds.labels(model.id, endpoint).observe(dur)
                if span is not None:  # metadata only, never prompt/completion text
                    span.update(
                        metadata={
                            "model_id": model.id,
                            "role": role,
                            "digest": model.pinned_digest,
                            "queue_ms": round(queue_s * 1000),
                            "latency_ms": round(dur * 1000),
                            "prompt_tokens": usage.get("prompt_tokens"),
                            "completion_tokens": usage.get("completion_tokens"),
                            "code": code,
                        }
                    )

    @app.get("/metrics")
    async def prom() -> Response:
        return Response(generate_latest(metrics.registry), media_type=CONTENT_TYPE_LATEST)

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
    async def chat(
        request: Request, response: Response, body: Annotated[dict[str, Any], Body()]
    ) -> dict[str, Any]:
        if body.get("stream"):
            raise WardenError("STREAMING_NOT_SUPPORTED", "streaming is not supported in M0", 400)
        return await _serve(request, "chat", body, ollama.chat, response)

    @app.post("/v1/embeddings", dependencies=[Depends(require_token)])
    async def embeddings(
        request: Request, response: Response, body: Annotated[dict[str, Any], Body()]
    ) -> dict[str, Any]:
        return await _serve(request, "embeddings", body, ollama.embeddings, response)

    return app


app = create_app()
