from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict
from warden_api.web.app import WebSettings, create_browser_app


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str


def make_app() -> FastAPI:
    async def no_pool() -> Any:
        raise AssertionError("not used")

    class Redis:
        async def aclose(self) -> None:
            pass

    app = create_browser_app(no_pool, Redis(), object(), WebSettings("https://testserver"))

    @app.post("/t")
    async def post(body: Body) -> dict[str, str]:
        return {"name": body.name}

    @app.get("/boom")
    async def boom() -> None:
        raise RuntimeError("secret internal detail")

    return app


@pytest.fixture
async def client() -> Any:
    transport = httpx.ASGITransport(app=make_app(), raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as c:
        yield c


async def test_body_too_large(client: httpx.AsyncClient) -> None:
    r = await client.post("/t", content=b"x" * 65537, headers={"Content-Type": "application/json"})
    assert r.status_code == 413
    assert r.json() == {"code": "BODY_TOO_LARGE", "message": r.json()["message"]}
    assert r.headers["cache-control"] == "no-store"


async def test_chunked_body_too_large(client: httpx.AsyncClient) -> None:
    async def gen() -> Any:
        for _ in range(65):
            yield b"x" * 1024

    r = await client.post("/t", content=gen(), headers={"Content-Type": "application/json"})
    assert r.status_code == 413
    assert r.json()["code"] == "BODY_TOO_LARGE"
    assert r.headers["cache-control"] == "no-store"


async def test_json_required(client: httpx.AsyncClient) -> None:
    r = await client.post("/t", content=b'{"name":"a"}', headers={"Content-Type": "text/plain"})
    assert r.status_code == 415
    assert r.json()["code"] == "JSON_REQUIRED"
    r = await client.post("/t", json={"name": "a"})
    assert r.status_code == 200


async def test_extra_field_is_bad_request(client: httpx.AsyncClient) -> None:
    r = await client.post("/t", json={"name": "a", "role": "admin"})
    assert r.status_code == 422
    assert set(r.json()) == {"code", "message"}
    assert r.json()["code"] == "BAD_REQUEST"
    assert "admin" not in r.text  # the submitted value is never echoed


async def test_unhandled_is_internal_without_traceback(client: httpx.AsyncClient) -> None:
    r = await client.get("/boom")
    assert r.status_code == 500
    assert r.json() == {"code": "INTERNAL", "message": "internal error"}
    assert "secret internal detail" not in r.text
    assert "Traceback" not in r.text
    assert r.headers["cache-control"] == "no-store"


async def test_no_store_everywhere_and_no_cors(client: httpx.AsyncClient) -> None:
    for r in (
        await client.get("/nope"),
        await client.post("/t", json={"name": "a"}),
        await client.options(
            "/t",
            headers={"Origin": "https://evil.test", "Access-Control-Request-Method": "POST"},
        ),
    ):
        assert r.headers["cache-control"] == "no-store"
        assert not [h for h in r.headers if h.lower().startswith("access-control-")]


def test_settings_refuse_empty_origin() -> None:
    with pytest.raises(ValueError, match="WARDEN_UI_ORIGIN"):
        WebSettings("")


@pytest.mark.parametrize(
    "origin",
    [
        "https://testserver/",
        "https://testserver/app",
        "testserver",
        "ftp://x",
        "https://u@x",
        "https://x?q=1",
        " ",
    ],
)
def test_settings_refuse_bad_origin(origin: str) -> None:
    with pytest.raises(ValueError, match="WARDEN_UI_ORIGIN"):
        WebSettings(origin)


@pytest.mark.parametrize("origin", ["https://testserver", "http://127.0.0.1:18443"])
def test_settings_accept_origin(origin: str) -> None:
    assert WebSettings(origin).ui_origin == origin


async def test_error_shapes_and_no_openapi(client: httpx.AsyncClient) -> None:
    r = await client.get("/nope")
    assert (r.status_code, r.json()["code"], set(r.json())) == (
        404,
        "NOT_FOUND",
        {"code", "message"},
    )
    r = await client.get("/t")  # POST-only route
    assert (r.status_code, r.json()["code"], set(r.json())) == (
        405,
        "METHOD_NOT_ALLOWED",
        {"code", "message"},
    )
    for path in ("/openapi.json", "/docs", "/redoc"):
        assert (await client.get(path)).status_code == 404
