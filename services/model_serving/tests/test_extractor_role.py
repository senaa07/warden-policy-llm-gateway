from typing import Any

import pytest
import respx
from test_cli import DIGEST, OLLAMA, FakeDb
from warden_model_serving import cli
from warden_model_serving.bench import run
from warden_model_serving.bench.common import SuiteResult

TAG = "llama3.1:latest"
MID = f"{TAG}@{'a' * 12}"


def _approved(roles: list[str]) -> FakeDb:
    row = {
        "id": MID, "model_tag": TAG, "pinned_digest": DIGEST, "roles": roles,
        "embedding_dim": None, "status": "approved",
    }  # fmt: skip
    return FakeDb(rows=[row])


def _bench(monkeypatch: pytest.MonkeyPatch, exact: float) -> None:
    """Stored-benchmark stand-in: the extraction verdict comes from the real bar."""

    def fake(*_: Any, **__: Any) -> list[SuiteResult]:
        ok = run.passes_extraction(exact, 1.0, 833.0, 3000.0)
        return [
            SuiteResult("extraction_v1", "extractor", exact_match=exact, schema_valid_rate=1.0,
                        latency_p95_ms=833.0, passed=ok),
            SuiteResult("throughput", "extractor", tokens_per_sec=47.0, passed=True),
        ]  # fmt: skip

    monkeypatch.setattr(cli, "run_for_roles", fake)


@pytest.fixture(autouse=True)
def _env(respx_mock: respx.MockRouter, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MODEL_SERVING_EXTRACTOR_BAR", raising=False)
    respx_mock.get(f"{OLLAMA}/api/tags").respond(json={"models": [{"name": TAG, "digest": DIGEST}]})


def test_add_role_passes_at_0885_and_keeps_planner_local(monkeypatch: pytest.MonkeyPatch) -> None:
    _bench(monkeypatch, 0.885)
    db = _approved(["planner_local"])
    assert cli.main(["add-role", TAG, "extractor"], db) == 0
    assert db.writes[-1] == ("add_role", (MID, "extractor"))  # added, nothing removed
    assert [k for k, _ in db.writes] == ["bench", "add_role"]
    assert db.rows[0]["roles"] == ["planner_local"]  # approve() was never called


def test_add_role_refused_at_086(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _bench(monkeypatch, 0.86)
    db = _approved(["planner_local"])
    assert cli.main(["add-role", TAG, "extractor"], db) == 2
    assert [k for k, _ in db.writes] == ["bench"]
    assert "exact-match bar 0.88" in capsys.readouterr().err


def test_add_role_refused_on_role_conflict_and_replace_takes_over(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _bench(monkeypatch, 0.885)
    db = _approved(["planner_local"])
    db.holders = [{"id": "other:latest@bbb", "roles": ["extractor"]}]
    assert cli.main(["add-role", TAG, "extractor"], db) == 2
    assert db.writes == []
    assert "--replace" in capsys.readouterr().err
    assert cli.main(["add-role", TAG, "extractor", "--replace"], db) == 0
    assert db.writes[-1] == ("add_role", (MID, "extractor", True))
