import asyncio
import contextlib
import json
import time
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx
import pytest
import respx
from warden_model_serving.main import create_app
from warden_model_serving.ollama import OllamaClient
from warden_model_serving.registry import Registry, ServedModel

OLLAMA = "http://ollama:11434"
AUTH = {"Authorization": "Bearer test-token"}
CHAT = {"model": "planner_local", "messages": [{"role": "user", "content": "say ok"}]}


def _row(tag: str, status: str = "approved") -> dict[str, Any]:
    return {
        "id": f"{tag}@abc", "model_tag": tag, "pinned_digest": "sha256:abc",
        "roles": ["embedder"] if "nomic" in tag else ["planner_local"],
        "status": status, "max_concurrency": 1, "keep_alive": "30m", "embedding_dim": 768,
    }  # fmt: skip


async def make_registry(*tags: str) -> Registry:
    async def fetch() -> list[Any]:
        return [_row(t) for t in tags]

    async def write(m: ServedModel, observed: str | None) -> None:
        return None

    reg = Registry(fetch, write)
    await reg.reload()
    return reg


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    reg = await make_registry("llama3.1:latest", "nomic-embed-text:latest")
    app = create_app(ollama_url=OLLAMA, token="test-token", registry=reg)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://svc"
    ) as c:
        yield c


async def test_passthrough_and_role_forwarding(client: httpx.AsyncClient) -> None:
    # was test_chat_passthrough
    reply = {"id": "x", "choices": [{"message": {"role": "assistant", "content": "ok"}}]}
    with respx.mock:
        route = respx.post(f"{OLLAMA}/v1/chat/completions").respond(200, json=reply)
        r = await client.post("/v1/chat/completions", json=CHAT, headers=AUTH)
    assert r.status_code == 200
    assert r.json() == reply
    assert json.loads(route.calls.last.request.content) == {
        **CHAT,
        "model": "llama3.1:latest",
        "reasoning_effort": "none",
    }

    # was test_embeddings_passthrough
    body = {"model": "embedder", "input": "hi"}
    reply = {"data": [{"embedding": [0.1]}]}
    with respx.mock:
        respx.post(f"{OLLAMA}/v1/embeddings").respond(200, json=reply)
        r = await client.post("/v1/embeddings", json=body, headers=AUTH)
    assert r.status_code == 200
    assert r.json() == reply

    # was test_role_resolved_to_tag_on_forward
    with respx.mock:
        route = respx.post(f"{OLLAMA}/v1/embeddings").respond(200, json={"data": []})
        r = await client.post(
            "/v1/embeddings", json={"model": "embedder", "input": "x"}, headers=AUTH
        )
    assert r.status_code == 200
    assert json.loads(route.calls.last.request.content)["model"] == "nomic-embed-text:latest"

    # was test_extractor_message_names_role
    r = await client.post("/v1/chat/completions", json={**CHAT, "model": "extractor"}, headers=AUTH)
    assert r.json()["message"] == "no approved model for role extractor"

    # was test_stream_rejected
    r = await client.post("/v1/chat/completions", json={**CHAT, "stream": True}, headers=AUTH)
    assert r.status_code == 400
    assert r.json()["code"] == "STREAMING_NOT_SUPPORTED"


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer wrong"}])
async def test_missing_or_bad_token_401(client: httpx.AsyncClient, headers: dict[str, str]) -> None:
    r = await client.post("/v1/chat/completions", json=CHAT, headers=headers)
    assert r.status_code == 401
    assert r.json()["code"] == "UNAUTHENTICATED"


async def test_upstream_failures_are_503_502_never_echo(client: httpx.AsyncClient) -> None:
    # was test_chat_ollama_down
    with respx.mock:
        respx.post(f"{OLLAMA}/v1/chat/completions").mock(side_effect=httpx.ConnectError("down"))
        r = await client.post("/v1/chat/completions", json=CHAT, headers=AUTH)
    assert r.status_code == 503
    assert r.json()["code"] == "OLLAMA_UNAVAILABLE"

    # was test_chat_connect_timeout
    with respx.mock:
        respx.post(f"{OLLAMA}/v1/chat/completions").mock(
            side_effect=httpx.ConnectTimeout("blackhole")
        )
        r = await client.post("/v1/chat/completions", json=CHAT, headers=AUTH)
    assert r.status_code == 503
    assert r.json()["code"] == "OLLAMA_UNAVAILABLE"

    # was test_chat_non_json_200_is_502
    with respx.mock:
        respx.post(f"{OLLAMA}/v1/chat/completions").respond(200, text="not json")
        r = await client.post("/v1/chat/completions", json=CHAT, headers=AUTH)
    assert r.status_code == 502
    assert r.json()["code"] == "OLLAMA_ERROR"

    # was test_ollama_rejection_does_not_echo_body
    with respx.mock:
        respx.post(f"{OLLAMA}/v1/chat/completions").respond(400, text="SECRET-UPSTREAM-BODY")
        r = await client.post("/v1/chat/completions", json=CHAT, headers=AUTH)
    assert r.status_code == 400
    assert r.json() == {"code": "OLLAMA_REJECTED", "message": "ollama rejected the request (400)"}

    # was test_ps_failure_during_guard_is_503_without_reply
    with respx.mock:
        respx.post(f"{OLLAMA}/v1/chat/completions").respond(200, json=_reply(10))
        respx.get(f"{OLLAMA}/api/ps").mock(side_effect=httpx.ConnectError("down"))
        r = await client.post("/v1/chat/completions", json=CHAT, headers=AUTH)
    assert r.status_code == 503
    assert r.json()["code"] == "OLLAMA_UNAVAILABLE"
    assert "choices" not in r.json()


def test_empty_token_fails_closed() -> None:
    with pytest.raises(RuntimeError):
        create_app(ollama_url=OLLAMA, token="")


async def test_client_connect_timeout_is_2s(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[httpx.Timeout] = []
    real = httpx.AsyncClient

    def spy(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        seen.append(kwargs["timeout"])
        return real(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", spy)
    oc = OllamaClient(OLLAMA, timeout_s=120.0)
    with respx.mock:
        respx.post(f"{OLLAMA}/v1/chat/completions").respond(200, json={})
        respx.get(f"{OLLAMA}/api/tags").respond(200, json={"models": []})
        await oc.chat({})
        await oc.tags()
    assert seen[0].connect == 2.0 and seen[0].read == 120.0
    assert seen[1].connect == 2.0 and seen[1].read == 2.0


@pytest.mark.parametrize("path", ["/v1/chat/completions", "/v1/embeddings"])
async def test_unapproved_model_403_without_ollama_call(
    client: httpx.AsyncClient, path: str
) -> None:
    with respx.mock(assert_all_called=False) as m:
        route = m.post(f"{OLLAMA}{path}").respond(200, json={})
        r = await client.post(
            path, json={"model": "evil:1b", "messages": [], "input": "x"}, headers=AUTH
        )
    assert r.status_code == 403
    assert r.json()["code"] == "MODEL_NOT_APPROVED"
    assert not route.called


@pytest.mark.parametrize(
    ("path", "model", "code"),
    [
        ("/v1/chat/completions", "llama3.1:latest", "MODEL_NOT_APPROVED"),  # raw tag refused
        ("/v1/chat/completions", "extractor", "MODEL_NOT_APPROVED"),  # no approved extractor
        ("/v1/chat/completions", "embedder", "MODEL_NOT_APPROVED"),  # embedder not on chat
        ("/v1/embeddings", "planner_local", "MODEL_NOT_APPROVED"),  # non-embedder on embeddings
        ("/v1/embeddings", "nomic-embed-text:latest", "MODEL_NOT_APPROVED"),
    ],
)
async def test_role_routing_refusals_no_ollama_call(
    client: httpx.AsyncClient, path: str, model: str, code: str
) -> None:
    with respx.mock(assert_all_called=False) as m:
        route = m.post(f"{OLLAMA}{path}").respond(200, json={})
        r = await client.post(path, json={"model": model, "input": "x"}, headers=AUTH)
    assert r.status_code == 403
    assert r.json()["code"] == code
    assert not route.called


async def test_db_down_at_startup_serves_503(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WARDEN_DATABASE_URL", "postgres://u:p@127.0.0.1:1/x")
    app = create_app(ollama_url=OLLAMA, token="test-token")
    t0 = time.monotonic()
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://svc") as c,
    ):
        assert (await c.get("/healthz")).status_code == 200
        assert (await c.get("/readyz")).status_code == 503
        r = await c.post("/v1/chat/completions", json=CHAT, headers=AUTH)
    assert r.status_code == 503
    assert r.json()["code"] == "REGISTRY_UNAVAILABLE"
    assert time.monotonic() - t0 < 8


async def test_metrics_after_chat_no_text(client: httpx.AsyncClient) -> None:
    reply = {"choices": [], "usage": {"prompt_tokens": 3, "completion_tokens": 5}}
    with respx.mock:
        respx.post(f"{OLLAMA}/v1/chat/completions").respond(200, json=reply)
        respx.get(f"{OLLAMA}/api/ps").respond(200, json={"models": []})
        body = {"model": "planner_local", "messages": [{"role": "user", "content": "SECRET-X"}]}
        await client.post("/v1/chat/completions", json=body, headers=AUTH)
    r = await client.get("/metrics")
    assert r.status_code == 200
    assert (
        'warden_model_requests_total{code="200",endpoint="chat",'
        'model="llama3.1:latest@abc"} 1.0' in r.text
    )
    assert "warden_model_completion_tokens_per_second_count" in r.text
    assert "SECRET-X" not in r.text


async def test_disconnected_client_skips_ollama_call(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def gone(self: Any) -> bool:
        return True

    monkeypatch.setattr("starlette.requests.Request.is_disconnected", gone)
    with respx.mock:
        route = respx.post(f"{OLLAMA}/v1/chat/completions").respond(200, json={"choices": []})
        r = await client.post("/v1/chat/completions", json=CHAT, headers=AUTH)
    assert not route.called
    assert r.status_code == 499
    m = await client.get("/metrics")
    assert 'code="499",endpoint="chat"' in m.text


async def test_busy_http_retry_after(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MODEL_SERVING_QUEUE_MAX", "0")
    reg = await make_registry("llama3.1:latest")
    app = create_app(ollama_url=OLLAMA, token="test-token", registry=reg)
    gate = asyncio.Event()

    async def slow(request: httpx.Request) -> httpx.Response:
        await gate.wait()
        return httpx.Response(200, json={"choices": []})

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://svc"
    ) as c:
        with respx.mock:
            respx.post(f"{OLLAMA}/v1/chat/completions").mock(side_effect=slow)
            first = asyncio.create_task(c.post("/v1/chat/completions", json=CHAT, headers=AUTH))
            await asyncio.sleep(0.05)
            r = await c.post("/v1/chat/completions", json=CHAT, headers=AUTH)
            gate.set()
            await first
    assert r.status_code == 503
    assert r.json()["code"] == "MODEL_BUSY"
    assert r.headers["retry-after"] == "1"


class _FakeSpan:
    def __init__(self) -> None:
        self.updates: list[dict[str, Any]] = []
        self.trace_context: dict[str, str] | None = None

    def update(self, **kw: Any) -> None:
        self.updates.append(kw)


class _FakeLangfuse:
    def __init__(self) -> None:
        self.spans: list[tuple[str, _FakeSpan]] = []

    @contextlib.contextmanager
    def start_as_current_observation(
        self, name: str, trace_context: dict[str, str] | None = None
    ) -> Iterator[_FakeSpan]:
        span = _FakeSpan()
        span.trace_context = trace_context
        self.spans.append((name, span))
        yield span


async def test_langfuse_span_metadata_only(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _FakeLangfuse()
    monkeypatch.setenv("LANGFUSE_PUBLIC_KEY", "pk")
    monkeypatch.setenv("LANGFUSE_SECRET_KEY", "sk")
    monkeypatch.setenv("LANGFUSE_HOST", "http://langfuse-web:3000")  # keys alone no longer count
    monkeypatch.setattr("warden_common.tracing.get_langfuse", lambda: fake)
    reply = {
        "choices": [{"message": {"role": "assistant", "content": "COMPLETION-TXT"}}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 5},
    }
    body = {"model": "planner_local", "messages": [{"role": "user", "content": "PROMPT-TXT"}]}
    with respx.mock:
        respx.post(f"{OLLAMA}/v1/chat/completions").respond(200, json=reply)
        respx.get(f"{OLLAMA}/api/ps").respond(200, json={"models": []})
        tp = "00-" + "ab" * 16 + "-" + "cd" * 8 + "-01"  # the gateway generation's traceparent
        r = await client.post(
            "/v1/chat/completions", json=body, headers={**AUTH, "traceparent": tp}
        )
    assert r.headers["x-warden-served-model"] == "llama3.1:latest"  # the gateway names the model
    assert len(fake.spans) == 1
    name, span = fake.spans[0]
    assert name == "model-serving · chat (planner_local)"
    assert span.trace_context == {"trace_id": "ab" * 16, "parent_span_id": "cd" * 8}
    sent = span.updates[-1]
    assert set(sent) == {"metadata"}
    assert set(sent["metadata"]) == {
        "model_id", "role", "digest", "queue_ms", "latency_ms",
        "prompt_tokens", "completion_tokens", "code",
    }  # fmt: skip
    assert sent["metadata"]["code"] == 200
    assert "PROMPT-TXT" not in str(fake.spans) + str(span.updates)
    assert "COMPLETION-TXT" not in str(span.updates)


def _ps(ctx: int | None) -> dict[str, Any]:
    m: dict[str, Any] = {"name": "llama3.1:latest", "model": "llama3.1:latest", "size": 1}
    if ctx is not None:
        m["context_length"] = ctx
    return {"models": [m]}


def _reply(prompt_tokens: int) -> dict[str, Any]:
    return {
        "choices": [{"message": {"role": "assistant", "content": "ok"}}],
        "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": 3},
    }


@pytest.mark.parametrize("tokens", [4096, 5000])
async def test_truncated_prompt_is_refused(client: httpx.AsyncClient, tokens: int) -> None:
    with respx.mock:
        respx.post(f"{OLLAMA}/v1/chat/completions").respond(200, json=_reply(tokens))
        respx.get(f"{OLLAMA}/api/ps").respond(200, json=_ps(4096))
        r = await client.post("/v1/chat/completions", json=CHAT, headers=AUTH)
    assert r.status_code == 422
    assert r.json() == {
        "code": "PROMPT_TRUNCATED",
        "message": "prompt exceeds the model context window (4096 tokens)",
    }


async def test_prompt_within_context_is_served(client: httpx.AsyncClient) -> None:
    with respx.mock:
        respx.post(f"{OLLAMA}/v1/chat/completions").respond(200, json=_reply(4095))
        respx.get(f"{OLLAMA}/api/ps").respond(200, json=_ps(4096))
        r = await client.post("/v1/chat/completions", json=CHAT, headers=AUTH)
    assert r.status_code == 200


async def test_unreported_context_length_does_not_block(
    client: httpx.AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("WARNING")
    with respx.mock:
        respx.post(f"{OLLAMA}/v1/chat/completions").respond(200, json=_reply(99999))
        respx.get(f"{OLLAMA}/api/ps").respond(200, json=_ps(None))
        r = await client.post("/v1/chat/completions", json=CHAT, headers=AUTH)
    assert r.status_code == 200
    assert "truncation guard skipped" in caplog.text


async def test_unavailable_logs_the_cause(
    client: httpx.AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    with respx.mock, caplog.at_level("WARNING"):
        respx.post(f"{OLLAMA}/v1/chat/completions").mock(side_effect=httpx.ReadTimeout("slow"))
        r = await client.post("/v1/chat/completions", json=CHAT, headers=AUTH)
    assert r.status_code == 503
    assert "ReadTimeout" in caplog.text
