import time
from collections.abc import AsyncIterator

import httpx
import pytest
import respx
from warden_model_serving.main import create_app

OLLAMA = "http://ollama:11434"
AUTH = {"Authorization": "Bearer test-token"}
CHAT = {"model": "llama3.1:latest", "messages": [{"role": "user", "content": "say ok"}]}


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(ollama_url=OLLAMA, token="test-token")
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
    import json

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
