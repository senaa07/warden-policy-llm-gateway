import pytest
from fastapi import FastAPI
from warden_api.serve import build_servers, web_bind_host


def test_web_bind_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WARDEN_WEB_BIND_HOST", raising=False)
    assert web_bind_host() == "127.0.0.1"  # default: loopback
    monkeypatch.setenv("WARDEN_WEB_BIND_HOST", "10.231.78.200")
    assert web_bind_host() == "10.231.78.200"
    for bad in ("0.0.0.0", "::", "api", ""):  # never a wildcard or a name
        monkeypatch.setenv("WARDEN_WEB_BIND_HOST", bad)
        with pytest.raises(ValueError):
            web_bind_host()
    main, web = build_servers(FastAPI(), FastAPI(), "10.231.78.200")
    assert (main.config.port, web.config.port) == (8000, 8001)
    assert web.config.host == "10.231.78.200"
