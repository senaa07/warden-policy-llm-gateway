import asyncio
import json
import time
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
import respx
from warden_model_serving.main import create_app
from warden_model_serving.ollama import OllamaClient
from warden_model_serving.registry import Registry, ServedModel

OLLAMA = "http://ollama:11434"
AUTH = {"Authorization": "Bearer test-token"}
CHAT = {"model": "llama3.1:latest", "messages": [{"role": "user", "content": "say ok"}]}


def _row(tag: str, status: str = "approved") -> dict[str, Any]:
    return {
        "id": f"{tag}@abc", "model_tag": tag, "pinned_digest": "sha256:abc", "roles": ["embedder"],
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


async def test_chat_passthrough(client: httpx.AsyncClient) -> None:
    reply = {"id": "x", "choices": [{"message": {"role": "assistant", "content": "ok"}}]}
    with respx.mock:
        route = respx.post(f"{OLLAMA}/v1/chat/completions").respond(200, json=reply)
        r = await client.post("/v1/chat/completions", json=CHAT, headers=AUTH)
    assert r.status_code == 200
    assert r.json() == reply
    assert json.loads(route.calls.last.request.content) == CHAT


async def test_embeddings_passthrough(client: httpx.AsyncClient) -> None:
    body = {"model": "llama3.1:latest", "input": "hi"}
    reply = {"data": [{"embedding": [0.1]}]}
    with respx.mock:
        respx.post(f"{OLLAMA}/v1/embeddings").respond(200, json=reply)
        r = await client.post("/v1/embeddings", json=body, headers=AUTH)
    assert r.status_code == 200
    assert r.json() == reply


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer wrong"}])
async def test_missing_or_bad_token_401(client: httpx.AsyncClient, headers: dict[str, str]) -> None:
    r = await client.post("/v1/chat/completions", json=CHAT, headers=headers)
    assert r.status_code == 401
    assert r.json()["code"] == "UNAUTHENTICATED"


async def test_readyz_ok(client: httpx.AsyncClient) -> None:
    with respx.mock:
        respx.get(f"{OLLAMA}/api/version").respond(200, json={"version": "0.1"})
        r = await client.get("/readyz")
    assert r.status_code == 200


async def test_readyz_ollama_down(client: httpx.AsyncClient) -> None:
    with respx.mock:
        respx.get(f"{OLLAMA}/api/version").mock(side_effect=httpx.ConnectError("down"))
        t = time.monotonic()
        r = await client.get("/readyz")
    assert time.monotonic() - t < 2.5
    assert r.status_code == 503
    assert r.json()["code"] == "OLLAMA_UNAVAILABLE"


async def test_chat_ollama_down(client: httpx.AsyncClient) -> None:
    with respx.mock:
        respx.post(f"{OLLAMA}/v1/chat/completions").mock(side_effect=httpx.ConnectError("down"))
        r = await client.post("/v1/chat/completions", json=CHAT, headers=AUTH)
    assert r.status_code == 503
    assert r.json()["code"] == "OLLAMA_UNAVAILABLE"


async def test_stream_rejected(client: httpx.AsyncClient) -> None:
    r = await client.post("/v1/chat/completions", json={**CHAT, "stream": True}, headers=AUTH)
    assert r.status_code == 400
    assert r.json()["code"] == "STREAMING_NOT_SUPPORTED"


def test_empty_token_fails_closed() -> None:
    with pytest.raises(RuntimeError):
        create_app(ollama_url=OLLAMA, token="")


async def test_readyz_connect_timeout(client: httpx.AsyncClient) -> None:
    with respx.mock:
        respx.get(f"{OLLAMA}/api/version").mock(side_effect=httpx.ConnectTimeout("blackhole"))
        r = await client.get("/readyz")
    assert r.status_code == 503
    assert r.json()["code"] == "OLLAMA_UNAVAILABLE"


async def test_chat_connect_timeout(client: httpx.AsyncClient) -> None:
    with respx.mock:
        respx.post(f"{OLLAMA}/v1/chat/completions").mock(
            side_effect=httpx.ConnectTimeout("blackhole")
        )
        r = await client.post("/v1/chat/completions", json=CHAT, headers=AUTH)
    assert r.status_code == 503
    assert r.json()["code"] == "OLLAMA_UNAVAILABLE"


async def test_readyz_slow_version_bounded(client: httpx.AsyncClient) -> None:
    async def slow(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(10)
        return httpx.Response(200, json={"version": "0.1"})

    with respx.mock:
        respx.get(f"{OLLAMA}/api/version").mock(side_effect=slow)
        t = time.monotonic()
        r = await client.get("/readyz")
    assert time.monotonic() - t < 2.5
    assert r.status_code == 503
    assert r.json()["code"] == "OLLAMA_UNAVAILABLE"


async def test_chat_non_json_200_is_502(client: httpx.AsyncClient) -> None:
    with respx.mock:
        respx.post(f"{OLLAMA}/v1/chat/completions").respond(200, text="not json")
        r = await client.post("/v1/chat/completions", json=CHAT, headers=AUTH)
    assert r.status_code == 502
    assert r.json()["code"] == "OLLAMA_ERROR"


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
        respx.get(f"{OLLAMA}/api/version").respond(200, json={"version": "1"})
        await oc.chat({})
        await oc.version()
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


async def test_bare_tag_normalized_on_forward(client: httpx.AsyncClient) -> None:
    with respx.mock:
        route = respx.post(f"{OLLAMA}/v1/embeddings").respond(200, json={"data": []})
        r = await client.post(
            "/v1/embeddings", json={"model": "nomic-embed-text", "input": "x"}, headers=AUTH
        )
    assert r.status_code == 200
    assert json.loads(route.calls.last.request.content)["model"] == "nomic-embed-text:latest"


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
