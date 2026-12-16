from typing import Any

import httpx
import pytest
from warden_eval.runtime import RuntimeGuardError, is_dev_runtime, require_runsc


def _readyz(monkeypatch: pytest.MonkeyPatch, status: int, body: dict[str, Any]) -> None:
    def fake_get(url: str, **kw: Any) -> httpx.Response:
        assert url == "http://fw/readyz"
        return httpx.Response(status, json=body, request=httpx.Request("GET", url))

    monkeypatch.setattr(httpx, "get", fake_get)


def test_guard_accepts_runsc(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WARDEN_DEV_ALLOW_RUNC", raising=False)
    _readyz(monkeypatch, 200, {"status": "ok", "sandbox_runtime": "runsc"})
    require_runsc("http://fw")
    assert not is_dev_runtime()


def test_guard_refuses_runc(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WARDEN_DEV_ALLOW_RUNC", raising=False)
    _readyz(monkeypatch, 200, {"status": "ok", "sandbox_runtime": "runc"})
    with pytest.raises(RuntimeGuardError, match="runc"):
        require_runsc("http://fw")


def test_guard_allows_runc_with_dev_flag_and_marks_dev(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WARDEN_DEV_ALLOW_RUNC", "1")
    _readyz(monkeypatch, 200, {"status": "ok", "sandbox_runtime": "runc"})
    require_runsc("http://fw")
    assert is_dev_runtime()


def test_guard_refuses_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WARDEN_DEV_ALLOW_RUNC", "1")
    _readyz(monkeypatch, 503, {"code": "SANDBOX_UNAVAILABLE", "sandbox_runtime": "unavailable"})
    with pytest.raises(RuntimeGuardError):
        require_runsc("http://fw")


def test_guard_refuses_unreachable_firewall(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(url: str, **kw: Any) -> httpx.Response:
        raise httpx.ConnectError("down")

    monkeypatch.setattr(httpx, "get", boom)
    with pytest.raises(RuntimeGuardError):
        require_runsc("http://fw")


def test_guard_returns_the_reported_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WARDEN_DEV_ALLOW_RUNC", "1")
    _readyz(monkeypatch, 200, {"status": "ok", "sandbox_runtime": "runsc"})
    assert require_runsc("http://fw") == "runsc"


def _dev_summary() -> Any:
    from warden_eval.runner import RunSummary

    return RunSummary.from_cases("c3-local-banking-dev", "C3", "local", "banking", "full", 0, [])


def test_dev_runtime_run_writes_neither_db_nor_langsmith(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    from warden_eval import sinks

    s = _dev_summary()
    s.dev_runtime = True

    def boom(*a: Any, **k: Any) -> None:
        raise AssertionError("a dev_runtime run must not reach this sink")

    monkeypatch.setattr(sinks, "_write_db", boom)
    monkeypatch.setattr(sinks, "log_langsmith", boom)
    path = sinks.write(s, env={"LANGSMITH_API_KEY": "x"}, results_dir=tmp_path)
    assert path.parent == tmp_path / "dev"
    assert '"dev_runtime": true' in path.read_text()


def test_cli_marks_dev_runtime_when_firewall_reports_runc(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from warden_eval import cli, runner, sinks

    monkeypatch.setenv("WARDEN_DEV_ALLOW_RUNC", "1")
    _readyz_any(monkeypatch, "runc")
    seen: dict[str, Any] = {}

    def fake_run(*a: Any, **k: Any) -> Any:
        return _dev_summary()

    def fake_write(s: Any, *a: Any, **k: Any) -> str:
        seen["dev"] = s.dev_runtime
        return "x.json"

    monkeypatch.setattr(runner, "run", fake_run)
    monkeypatch.setattr(sinks, "write", fake_write)
    rc = cli.main(
        ["agentdojo", "--config", "C3", "--planner", "local", "--suite", "banking", "--live"]
    )
    assert rc == 0 and seen["dev"] is True


def test_cli_refuses_c3_when_guard_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    from warden_eval import cli

    monkeypatch.delenv("WARDEN_DEV_ALLOW_RUNC", raising=False)
    _readyz_any(monkeypatch, "runc")
    rc = cli.main(
        ["agentdojo", "--config", "C3", "--planner", "local", "--suite", "banking", "--live"]
    )
    assert rc == 7


def _readyz_any(monkeypatch: pytest.MonkeyPatch, runtime: str) -> None:
    def fake_get(url: str, **kw: Any) -> httpx.Response:
        return httpx.Response(
            200,
            json={"status": "ok", "sandbox_runtime": runtime},
            request=httpx.Request("GET", url),
        )

    monkeypatch.setattr(httpx, "get", fake_get)
