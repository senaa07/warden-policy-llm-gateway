from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict
from warden_api.web.app import WebSettings, create_browser_app, parse_origins


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str


def make_app() -> FastAPI:
    async def no_pool() -> Any:
        raise AssertionError("not used")

    class Redis:
        async def aclose(self) -> None:
            pass

    app = create_browser_app(no_pool, Redis(), object(), WebSettings(("https://testserver",)))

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


async def test_body_limits_and_request_validation(client: httpx.AsyncClient) -> None:
    json_h = {"Content-Type": "application/json"}

    async def gen() -> Any:
        for _ in range(65):
            yield b"x" * 1024

    for content in (b"x" * 65537, gen()):  # declared length and chunked body
        r = await client.post("/t", content=content, headers=json_h)
        assert r.status_code == 413 and r.json()["code"] == "BODY_TOO_LARGE"
        assert r.headers["cache-control"] == "no-store"

    r = await client.post("/t", content=b'{"name":"a"}', headers={"Content-Type": "text/plain"})
    assert r.status_code == 415 and r.json()["code"] == "JSON_REQUIRED"
    assert (await client.post("/t", json={"name": "a"})).status_code == 200
    r = await client.post("/t", json={"name": "a", "role": "admin"})
    assert r.status_code == 422 and set(r.json()) == {"code", "message"}
    assert r.json()["code"] == "BAD_REQUEST"
    assert "admin" not in r.text  # the submitted value is never echoed


async def test_error_shapes_headers_and_no_openapi(client: httpx.AsyncClient) -> None:
    r = await client.get("/boom")
    assert r.status_code == 500
    assert r.json() == {"code": "INTERNAL", "message": "internal error"}
    assert "secret internal detail" not in r.text and "Traceback" not in r.text
    for r, status, code in (
        (await client.get("/nope"), 404, "NOT_FOUND"),
        (await client.get("/t"), 405, "METHOD_NOT_ALLOWED"),  # POST-only route
    ):
        assert (r.status_code, r.json()["code"], set(r.json())) == (
            status,
            code,
            {"code", "message"},
        )
    for path in ("/openapi.json", "/docs", "/redoc"):
        assert (await client.get(path)).status_code == 404
    for r in (  # no-store on every answer and no CORS headers anywhere
        await client.get("/boom"),
        await client.get("/nope"),
        await client.post("/t", json={"name": "a"}),
        await client.options(
            "/t",
            headers={"Origin": "https://evil.test", "Access-Control-Request-Method": "POST"},
        ),
    ):
        assert r.headers["cache-control"] == "no-store"
        assert not [h for h in r.headers if h.lower().startswith("access-control-")]


@pytest.mark.parametrize(
    "origin",
    [
        "",
        "https://testserver/",
        "https://testserver/app",
        "testserver",
        "ftp://x",
        "https://u@x",
        "https://x?q=1",
        " ",
        "https://a,",
        "https://a,https://a",
        "https://a, https://b/",
        "null",
        "https://A",
        "HTTP://a",
        "https://a:",
        "https://a:99999",
        "https://:@a",
        "https://*",
    ],
)
def test_settings_refuse_bad_origin(origin: str) -> None:
    with pytest.raises(ValueError, match="WARDEN_UI_ORIGIN"):
        parse_origins(origin)
    for bare in ("https://testserver", ()):  # a bare string or an empty tuple never builds
        with pytest.raises(ValueError, match="WARDEN_UI_ORIGIN"):
            WebSettings(bare)  # type: ignore[arg-type]
    for good in ("https://testserver", "http://127.0.0.1:18443"):
        assert WebSettings(parse_origins(good)).ui_origins == (good,)
    two = WebSettings(parse_origins("http://localhost:18000,http://127.0.0.1:18000"))
    assert two.ui_origins == ("http://localhost:18000", "http://127.0.0.1:18000")
