import json
from itertools import product
from pathlib import Path

import httpx
import pytest
import respx
from test_classifier import MID, TAG, _approved
from test_cli import DIGEST, OLLAMA
from warden_api import topic as api
from warden_model_serving import cli
from warden_model_serving.bench import run, topic


def test_dataset_prompt_schema_match_the_api() -> None:
    items = run.load_jsonl(run.TOPIC_DATA)
    assert len(items) >= 80 and len({i["text"] for i in items}) == len(items)
    assert {i["topic"] for i in items} == {"on", "off"}
    assert (topic.SYSTEM, topic.SCHEMA, topic.AREAS) == (api.SYSTEM, api.SCHEMA, api.AREAS)
    assert topic.messages({"text": "q"}) == api.messages("q")
    for areas, got in product(([], ["mail"]), ("on", "off", "unsure")):
        reply = json.dumps({"areas": areas, "topic": got})
        parsed = api.parse(reply)
        assert parsed is not None and topic.label(reply) == parsed.topic
    held = run.load_jsonl(run.TOPIC_DATA.with_name("topic_heldout.jsonl"))
    texts = [i["text"] for i in items + held]
    assert len(set(texts)) == len(texts)  # held out: never part of the bar's set


@pytest.mark.parametrize(
    ("wrong", "want"),
    [
        pytest.param({}, 0, id="exact"),
        pytest.param({"work 0": "unsure", "off 0": "on"}, 0, id="doubt_and_slips_pass"),
        pytest.param({"work 1": "off"}, 2, id="one_work_question_refused"),
        pytest.param({f"off {n}": "on" for n in range(4)}, 2, id="off_topic_slips_through"),
    ],
)
def test_add_role_topic(
    respx_mock: respx.MockRouter,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    wrong: dict[str, str],
    want: int,
) -> None:
    monkeypatch.delenv("MODEL_SERVING_TOPIC_BAR", raising=False)
    answers = {f"work {n}": "on" for n in range(10)} | {f"off {n}": "off" for n in range(10)}
    f = tmp_path / "topic.jsonl"
    f.write_text("".join(json.dumps({"text": t, "topic": a}) + "\n" for t, a in answers.items()))
    monkeypatch.setattr(run, "TOPIC_DATA", f)
    answers |= wrong

    def chat(request: httpx.Request) -> httpx.Response:
        user = json.loads(request.content)["messages"][1]["content"]
        text = user.removeprefix("<<<QUESTION\n").removesuffix("\nQUESTION>>>")
        body = json.dumps({"areas": [], "topic": answers[text]})
        return httpx.Response(200, json={"message": {"content": body}})

    respx_mock.get(f"{OLLAMA}/api/tags").respond(json={"models": [{"name": TAG, "digest": DIGEST}]})
    respx_mock.get(f"{OLLAMA}/api/ps").respond(json={"models": []})
    respx_mock.post(f"{OLLAMA}/api/chat").mock(side_effect=chat)
    db = _approved(["planner_local"])
    assert cli.main(["add-role", TAG, "topic"], db) == want
    assert (("add_role", (MID, "topic")) in db.writes) == (want == 0)
