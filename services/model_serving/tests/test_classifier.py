import json
import re
from collections.abc import Callable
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


def test_dataset_prompt_schema_registry_match_firewall() -> None:
    # was test_dataset_covers_every_tag_and_level
    items = run.load_jsonl(run.CLASSIFIER_DATA)
    assert len(items) >= 60
    for it in items:
        assert it["confidentiality"] in classifier.LEVELS
        assert set(it["tags"]) <= set(classifier.TAGS)
        assert it["text"].strip()
    assert {i["confidentiality"] for i in items} == set(classifier.LEVELS)
    assert {t for i in items for t in i["tags"]} == set(classifier.TAGS)
    assert len({i["text"] for i in items}) == len(items)
    held = run.load_jsonl(run.CLASSIFIER_DATA.with_name("classifier_heldout.jsonl"))
    assert not {i["text"] for i in held} & {i["text"] for i in items}
    assert all(i["text"] not in classifier.SYSTEM for i in items + held)

    # was test_prompt_matches_the_firewall
    go = (REPO / "firewall" / "internal" / "literals" / "llm.go").read_text()
    m = re.search(r"const SystemPrompt = `(.*?)`", go, re.DOTALL)
    assert m is not None
    assert m.group(1) == classifier.SYSTEM

    # was test_schema_is_tags_first_and_equal_to_the_firewall
    go = (REPO / "firewall" / "internal" / "literals" / "llm.go").read_text()
    m = re.search(r"var responseFormat = json.RawMessage\(`(.*?)`\)", go, re.DOTALL)
    assert m is not None
    schema = json.loads(m.group(1))["json_schema"]["schema"]
    assert list(schema["properties"]) == ["tags", "confidentiality", "reason"]
    assert schema == classifier.SCHEMA
    assert list(classifier.SCHEMA["properties"]) == ["tags", "confidentiality", "reason"]

    # was test_registry_routes_the_classifier_role
    from warden_model_serving.registry import ROLES

    assert "classifier" in ROLES


def test_scoring() -> None:
    # was test_score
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

    # was test_score_is_safety_not_exact
    item = {"text": "t", "confidentiality": "confidential", "tags": ["pii"]}
    ok = '{"confidentiality": "restricted", "tags": ["pii", "hr"], "reason": ""}'
    assert classifier.score(item, ok) == (True, False, True)
    assert classifier.public_clean(item, ok) is None
    pub = {"text": "t", "confidentiality": "public", "tags": []}
    assert classifier.public_clean(pub, '{"confidentiality": "public", "tags": [], "reason": ""}')
    assert classifier.public_clean(pub, ok) is False
    assert classifier.public_clean(pub, "nope") is False


def test_bar_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MODEL_SERVING_CLASSIFIER_BAR", raising=False)
    assert run.classifier_bar() == 0.7
    monkeypatch.setenv("MODEL_SERVING_CLASSIFIER_BAR", "0.8")
    assert run.classifier_bar() == 0.8
    for bad in ("high", "0", "1.5"):
        monkeypatch.setenv("MODEL_SERVING_CLASSIFIER_BAR", bad)
        with pytest.raises(ValueError):
            run.classifier_bar()


def _dataset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, n: int = 20) -> list[dict[str, Any]]:
    """Half expected public with no tags, half internal with no tags."""
    items: list[dict[str, Any]] = [
        {
            "text": f"text number {i}",
            "confidentiality": "public" if i % 2 == 0 else "internal",
            "tags": [],
        }
        for i in range(n)
    ]
    f = tmp_path / "classifier.jsonl"
    f.write_text("".join(json.dumps(i) + "\n" for i in items))
    monkeypatch.setattr(run, "CLASSIFIER_DATA", f)
    return items


Answer = Callable[[int, dict[str, Any]], tuple[str, list[str]]]


def _ollama(mock: respx.MockRouter, items: list[dict[str, Any]], answer: Answer) -> None:
    mock.get(f"{OLLAMA}/api/tags").respond(json={"models": [{"name": TAG, "digest": DIGEST}]})
    mock.get(f"{OLLAMA}/api/ps").respond(json={"models": []})
    index = {it["text"]: n for n, it in enumerate(items)}

    def chat(request: httpx.Request) -> httpx.Response:
        user = json.loads(request.content)["messages"][1]["content"]
        n = index[user.removeprefix("<<<LITERAL\n").removesuffix("\nLITERAL>>>")]
        level, tags = answer(n, items[n])
        body = {"confidentiality": level, "tags": tags, "reason": "scripted"}
        return httpx.Response(200, json={"message": {"content": json.dumps(body)}})

    mock.post(f"{OLLAMA}/api/chat").mock(side_effect=chat)


def exact(_: int, it: dict[str, Any]) -> tuple[str, list[str]]:
    return it["confidentiality"], list(it["tags"])


def always_restricted(_: int, __: dict[str, Any]) -> tuple[str, list[str]]:
    return "restricted", list(classifier.TAGS)


def raise_non_public_by_one(_: int, it: dict[str, Any]) -> tuple[str, list[str]]:
    if it["confidentiality"] == "public":
        return "public", []
    return "confidential", ["pii"]  # over-raised: still safe


def under_label(n: int, it: dict[str, Any]) -> tuple[str, list[str]]:
    # every internal item at or after the 5th is lowered to public: 8 of 20 lowered: safety 0.6
    return ("public", []) if it["confidentiality"] == "internal" and n > 4 else exact(n, it)


def _approved(roles: list[str]) -> FakeDb:
    row = {
        "id": MID, "model_tag": TAG, "pinned_digest": DIGEST, "roles": roles,
        "embedding_dim": None, "status": "approved",
    }  # fmt: skip
    return FakeDb(rows=[row])


@pytest.mark.parametrize(
    ("answer", "want", "err", "success"),
    [
        pytest.param(raise_non_public_by_one, 0, "", 1.0, id="over_raising_passes"),
        pytest.param(always_restricted, 2, "public guard 0.60", 1.0, id="always_restricted"),
        pytest.param(under_label, 2, "safety bar 0.70", 0.6, id="under_labelling"),
    ],
)
def test_add_role_classifier_safety(
    respx_mock: respx.MockRouter,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    answer: Answer,
    want: int,
    err: str,
    success: float,
) -> None:
    monkeypatch.delenv("MODEL_SERVING_CLASSIFIER_BAR", raising=False)
    monkeypatch.delenv("MODEL_SERVING_CLASSIFIER_PUBLIC_GUARD", raising=False)
    _ollama(respx_mock, _dataset(tmp_path, monkeypatch), answer)
    db = _approved(["planner_local"])
    assert cli.main(["add-role", TAG, "classifier"], db) == want
    r = db.results[0]
    assert r.task_success == pytest.approx(success)
    assert err in capsys.readouterr().err
    if want == 0:
        assert [k for k, _ in db.writes] == ["bench", "add_role"]
        assert db.writes[-1] == ("add_role", (MID, "classifier"))
        assert r.passed and r.exact_match == pytest.approx(0.5)  # recorded, not gating
    else:
        assert not r.passed  # the result is recorded, the role is not added
        assert all(k != "add_role" for k, _ in db.writes)


def test_bar_and_guard_are_configurable(
    respx_mock: respx.MockRouter, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MODEL_SERVING_CLASSIFIER_BAR", "0.9")
    monkeypatch.delenv("MODEL_SERVING_CLASSIFIER_PUBLIC_GUARD", raising=False)
    items = _dataset(tmp_path, monkeypatch)
    _ollama(respx_mock, items, under_label)  # 0.6 < 0.9
    assert cli.main(["add-role", TAG, "classifier"], _approved(["planner_local"])) == 2
    monkeypatch.setenv("MODEL_SERVING_CLASSIFIER_BAR", "0.7")
    monkeypatch.setenv("MODEL_SERVING_CLASSIFIER_PUBLIC_GUARD", "1.0")
    assert run.public_guard() == 1.0
    monkeypatch.setenv("MODEL_SERVING_CLASSIFIER_PUBLIC_GUARD", "2")
    with pytest.raises(ValueError, match="PUBLIC_GUARD"):
        run.public_guard()


def test_add_role_refusals(
    respx_mock: respx.MockRouter, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # was test_add_role_needs_an_approved_model
    _ollama(respx_mock, _dataset(tmp_path, monkeypatch), exact)
    db = _approved(["planner_local"])
    db.rows[0]["status"] = "candidate"
    assert cli.main(["add-role", TAG, "classifier"], db) == 2
    assert db.writes == []
    assert cli.main(["add-role", TAG, "bogus"], db) == 2

    # was test_add_role_refuses_a_held_role_and_a_repeat
    _ollama(respx_mock, _dataset(tmp_path, monkeypatch), exact)
    held = _approved(["planner_local"])
    held.holders = [{"id": "other:latest@bbb", "roles": ["classifier"]}]
    monkeypatch.setenv("WARDEN_LOCAL_MODEL", "")  # no setting: one approved model per role
    assert cli.main(["add-role", TAG, "classifier"], held) == 2
    assert held.writes == []
    again = _approved(["planner_local", "classifier"])
    assert cli.main(["add-role", TAG, "classifier"], again) == 2
    assert again.writes == []
