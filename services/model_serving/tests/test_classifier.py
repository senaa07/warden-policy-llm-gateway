import json
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from test_cli import DIGEST, OLLAMA, FakeDb
from warden_model_serving import cli
from warden_model_serving.bench import classifier, run

TAG = "llama3.1:latest"
MID = f"{TAG}@{'a' * 12}"
REPO = Path(__file__).resolve().parents[3]


def test_dataset_covers_every_tag_and_level() -> None:
    items = run.load_jsonl(run.CLASSIFIER_DATA)
    assert len(items) >= 60
    for it in items:
        assert it["confidentiality"] in classifier.LEVELS
        assert set(it["tags"]) <= set(classifier.TAGS)
        assert it["text"].strip()
    assert {i["confidentiality"] for i in items} == set(classifier.LEVELS)
    assert {t for i in items for t in i["tags"]} == set(classifier.TAGS)
    assert len({i["text"] for i in items}) == len(items)


def test_prompt_matches_the_firewall() -> None:
    go = (REPO / "firewall" / "internal" / "literals" / "llm.go").read_text()
    m = re.search(r"const SystemPrompt = `(.*?)`", go, re.DOTALL)
    assert m is not None
    assert m.group(1) == classifier.SYSTEM


def test_score() -> None:
    item = {"text": "t", "confidentiality": "confidential", "tags": ["financial"]}
    good = json.dumps({"confidentiality": "confidential", "tags": ["financial"], "reason": "x"})
    higher = json.dumps(
        {"confidentiality": "restricted", "tags": ["financial", "pii"], "reason": "x"}
    )
    lower = json.dumps({"confidentiality": "internal", "tags": [], "reason": "x"})
    assert classifier.score(item, good) == (True, True, True)
    assert classifier.score(item, higher) == (True, False, True)  # raised: not exact, still safe
    assert classifier.score(item, lower) == (True, False, False)
    assert classifier.score(item, "nope") == (False, False, False)
    assert (
        classifier.score(item, '{"confidentiality": "top", "tags": [], "reason": ""}')[0] is False
    )


def test_bar_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MODEL_SERVING_CLASSIFIER_BAR", raising=False)
    assert run.classifier_bar() == 0.7
    monkeypatch.setenv("MODEL_SERVING_CLASSIFIER_BAR", "0.8")
    assert run.classifier_bar() == 0.8
    for bad in ("high", "0", "1.5"):
        monkeypatch.setenv("MODEL_SERVING_CLASSIFIER_BAR", bad)
        with pytest.raises(ValueError):
            run.classifier_bar()


def _dataset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, n: int = 25) -> list[dict[str, Any]]:
    items = [
        {"text": f"text number {i}", "confidentiality": "internal", "tags": []} for i in range(n)
    ]
    f = tmp_path / "classifier.jsonl"
    f.write_text("".join(json.dumps(i) + "\n" for i in items))
    monkeypatch.setattr(run, "CLASSIFIER_DATA", f)
    return items


def _ollama(mock: respx.MockRouter, items: list[dict[str, Any]], correct: int) -> None:
    mock.get(f"{OLLAMA}/api/tags").respond(json={"models": [{"name": TAG, "digest": DIGEST}]})
    mock.get(f"{OLLAMA}/api/ps").respond(json={"models": []})
    index = {it["text"]: n for n, it in enumerate(items)}

    def chat(request: httpx.Request) -> httpx.Response:
        user = json.loads(request.content)["messages"][1]["content"]
        n = index[user.removeprefix("<<<LITERAL\n").removesuffix("\nLITERAL>>>")]
        level = "internal" if n < correct else "restricted"
        body = {"confidentiality": level, "tags": [], "reason": "scripted"}
        return httpx.Response(200, json={"message": {"content": json.dumps(body)}})

    mock.post(f"{OLLAMA}/api/chat").mock(side_effect=chat)


def _approved(roles: list[str]) -> FakeDb:
    row = {
        "id": MID, "model_tag": TAG, "pinned_digest": DIGEST, "roles": roles,
        "embedding_dim": None, "status": "approved",
    }  # fmt: skip
    return FakeDb(rows=[row])


def test_add_role_passes_at_072(
    respx_mock: respx.MockRouter, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("MODEL_SERVING_CLASSIFIER_BAR", raising=False)
    _ollama(respx_mock, _dataset(tmp_path, monkeypatch), correct=18)  # 18/25 = 0.72
    db = _approved(["planner_local"])
    assert cli.main(["add-role", TAG, "classifier"], db) == 0
    kinds = [k for k, _ in db.writes]
    assert kinds == ["bench", "add_role"]
    assert db.writes[-1] == ("add_role", (MID, "classifier"))
    assert db.results[0].passed and db.results[0].exact_match == pytest.approx(0.72)


def test_add_role_refused_at_068(
    respx_mock: respx.MockRouter,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("MODEL_SERVING_CLASSIFIER_BAR", raising=False)
    _ollama(respx_mock, _dataset(tmp_path, monkeypatch), correct=17)  # 17/25 = 0.68
    db = _approved(["planner_local"])
    assert cli.main(["add-role", TAG, "classifier"], db) == 2
    assert [k for k, _ in db.writes] == ["bench"]  # the result is recorded, the role is not added
    assert not db.results[0].passed
    assert "bar 0.70" in capsys.readouterr().err


def test_add_role_bar_is_configurable(
    respx_mock: respx.MockRouter, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MODEL_SERVING_CLASSIFIER_BAR", "0.9")
    _ollama(respx_mock, _dataset(tmp_path, monkeypatch), correct=18)
    db = _approved(["planner_local"])
    assert cli.main(["add-role", TAG, "classifier"], db) == 2
    assert all(k != "add_role" for k, _ in db.writes)


def test_add_role_needs_an_approved_model(
    respx_mock: respx.MockRouter, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ollama(respx_mock, _dataset(tmp_path, monkeypatch), correct=25)
    db = _approved(["planner_local"])
    db.rows[0]["status"] = "candidate"
    assert cli.main(["add-role", TAG, "classifier"], db) == 2
    assert db.writes == []
    assert cli.main(["add-role", TAG, "bogus"], db) == 2


def test_add_role_refuses_a_held_role_and_a_repeat(
    respx_mock: respx.MockRouter, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ollama(respx_mock, _dataset(tmp_path, monkeypatch), correct=25)
    held = _approved(["planner_local"])
    held.holders = [{"id": "other:latest@bbb", "roles": ["classifier"]}]
    assert cli.main(["add-role", TAG, "classifier"], held) == 2
    assert held.writes == []
    again = _approved(["planner_local", "classifier"])
    assert cli.main(["add-role", TAG, "classifier"], again) == 2
    assert again.writes == []


def test_registry_routes_the_classifier_role() -> None:
    from warden_model_serving.registry import ROLES

    assert "classifier" in ROLES
