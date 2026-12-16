import httpx
import pytest
from warden_eval import runtime
from warden_eval.runtime import RuntimeGuardError, is_dev_runtime, require_runsc


def _readyz(monkeypatch, status: int, body: dict) -> None:
    def fake_get(url, **kw):
        assert url == "http://fw/readyz"
        return httpx.Response(status, json=body, request=httpx.Request("GET", url))

    monkeypatch.setattr(runtime.httpx, "get", fake_get)


def test_guard_accepts_runsc(monkeypatch):
    monkeypatch.delenv("WARDEN_DEV_ALLOW_RUNC", raising=False)
    _readyz(monkeypatch, 200, {"status": "ok", "sandbox_runtime": "runsc"})
    require_runsc("http://fw")
    assert not is_dev_runtime()


def test_guard_refuses_runc(monkeypatch):
    monkeypatch.delenv("WARDEN_DEV_ALLOW_RUNC", raising=False)
    _readyz(monkeypatch, 200, {"status": "ok", "sandbox_runtime": "runc"})
    with pytest.raises(RuntimeGuardError, match="runc"):
        require_runsc("http://fw")


def test_guard_allows_runc_with_dev_flag_and_marks_dev(monkeypatch):
    monkeypatch.setenv("WARDEN_DEV_ALLOW_RUNC", "1")
    _readyz(monkeypatch, 200, {"status": "ok", "sandbox_runtime": "runc"})
    require_runsc("http://fw")
    assert is_dev_runtime()


def test_guard_refuses_unavailable(monkeypatch):
    monkeypatch.setenv("WARDEN_DEV_ALLOW_RUNC", "1")
    _readyz(monkeypatch, 503, {"code": "SANDBOX_UNAVAILABLE", "sandbox_runtime": "unavailable"})
    with pytest.raises(RuntimeGuardError):
        require_runsc("http://fw")


def test_guard_refuses_unreachable_firewall(monkeypatch):
    def boom(url, **kw):
        raise httpx.ConnectError("down")

    monkeypatch.setattr(runtime.httpx, "get", boom)
    with pytest.raises(RuntimeGuardError):
        require_runsc("http://fw")
