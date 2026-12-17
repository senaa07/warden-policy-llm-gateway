import pytest
from fastapi import FastAPI
from warden_api.serve import build_servers, web_bind_host


def test_bind_host_default_is_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WARDEN_WEB_BIND_HOST", raising=False)
    assert web_bind_host() == "127.0.0.1"


def test_bind_host_is_the_configured_address(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WARDEN_WEB_BIND_HOST", "10.231.78.200")
    assert web_bind_host() == "10.231.78.200"


@pytest.mark.parametrize("bad", ["0.0.0.0", "::", "api", ""])
def test_bind_host_refuses_wildcard_and_names(monkeypatch: pytest.MonkeyPatch, bad: str) -> None:
    monkeypatch.setenv("WARDEN_WEB_BIND_HOST", bad)
    with pytest.raises(ValueError):
        web_bind_host()


def test_browser_server_binds_only_the_core_address() -> None:
    main, web = build_servers(FastAPI(), FastAPI(), "10.231.78.200")
    assert (main.config.port, web.config.port) == (8000, 8001)
    assert web.config.host == "10.231.78.200"
