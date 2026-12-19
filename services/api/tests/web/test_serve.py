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


def test_queue_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    from warden_api.serve import _int_env

    monkeypatch.delenv("WARDEN_RUN_WORKERS", raising=False)
    assert (_int_env("WARDEN_RUN_WORKERS", 4), _int_env("WARDEN_QUEUE_MAX", 100)) == (4, 100)
    for bad in ("0", "-1", "many"):
        monkeypatch.setenv("WARDEN_QUEUE_MAX", bad)
        with pytest.raises(ValueError, match="WARDEN_QUEUE_MAX"):
            _int_env("WARDEN_QUEUE_MAX", 100)


def test_similarity_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    from warden_api.serve import _similarity_env

    monkeypatch.delenv("WARDEN_ANSWER_MIN_SIMILARITY", raising=False)
    assert _similarity_env("WARDEN_ANSWER_MIN_SIMILARITY", 0.75) == 0.75
    monkeypatch.setenv("WARDEN_ANSWER_MIN_SIMILARITY", "1.5")  # above 1: matching is off
    assert _similarity_env("WARDEN_ANSWER_MIN_SIMILARITY", 0.75) == 1.5
    for bad in ("0", "-0.5", "nan", "inf", "high"):
        monkeypatch.setenv("WARDEN_ANSWER_MIN_SIMILARITY", bad)
        with pytest.raises(ValueError, match="WARDEN_ANSWER_MIN_SIMILARITY"):
            _similarity_env("WARDEN_ANSWER_MIN_SIMILARITY", 0.75)
