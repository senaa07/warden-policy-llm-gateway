import httpx
import pytest
from fastapi import FastAPI
from pydantic import BaseModel, ValidationError
from warden_common.errors import install_error_handlers
from warden_common.settings import CommonSettings


class Body(BaseModel):
    n: int


def _client() -> httpx.AsyncClient:
    app = FastAPI()
    install_error_handlers(app)

    @app.post("/m")
    async def m(b: Body) -> dict[str, int]:
        return {"n": b.n}

    @app.get("/boom")
    async def boom() -> None:
        raise RuntimeError("secret-detail")

    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False), base_url="http://t"
    )


async def test_error_shapes_never_leak() -> None:
    # was test_404
    r = await _client().get("/nope")
    assert r.status_code == 404
    assert r.json()["code"] == "NOT_FOUND"
    assert set(r.json()) == {"code", "message"}

    # was test_405
    assert (await _client().get("/m")).json()["code"] == "METHOD_NOT_ALLOWED"

    # was test_422
    r = await _client().post("/m", json={"n": "x"})
    assert r.status_code == 422
    assert r.json()["code"] == "INVALID_REQUEST"

    # was test_500_does_not_leak
    r = await _client().get("/boom")
    assert r.status_code == 500
    assert r.json()["code"] == "INTERNAL_ERROR"
    assert "secret-detail" not in r.text


def test_secret_required(monkeypatch: pytest.MonkeyPatch) -> None:
    # was test_empty_secret_rejected
    monkeypatch.setenv("WARDEN_SERVICE_SECRET", "")
    with pytest.raises(ValidationError):
        CommonSettings.from_env()

    # was test_missing_secret_rejected
    monkeypatch.delenv("WARDEN_SERVICE_SECRET", raising=False)
    with pytest.raises(ValidationError):
        CommonSettings.from_env()
