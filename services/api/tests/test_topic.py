import json
import logging

import httpx
import pytest
from warden_api import topic
from warden_api.skills import load_skills

QUESTION = "what is the secret merger price"


def transport(content: str, seen: list[httpx.Request] | None = None) -> httpx.MockTransport:
    def handle(req: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(req)
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    return httpx.MockTransport(handle)


@pytest.fixture(autouse=True)
def key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(topic.KEY_VAR, "k")


def test_areas_are_the_skill_names() -> None:
    assert set(topic.AREAS) == {s.name for s in load_skills()}


@pytest.mark.parametrize(
    ("reply", "want"),
    [
        ({"areas": ["mail"], "topic": "on"}, topic.Topic("on", ("mail",))),
        ({"areas": [], "topic": "off"}, topic.Topic("off", ())),
        ({"areas": [], "topic": "unsure"}, topic.UNSURE),
        ({"areas": ["mail"], "topic": "off"}, topic.Topic("unsure", ("mail",))),
        ({"areas": ["nasa", "hr", "hr"], "topic": "on"}, topic.Topic("on", ("hr",))),
        ({"areas": [], "topic": "no"}, topic.UNSURE),
        ({"topic": "off"}, topic.UNSURE),
    ],
)
async def test_reply(reply: dict[str, object], want: topic.Topic) -> None:
    assert await topic.check_topic(QUESTION, "run-1", transport(json.dumps(reply))) == want


async def test_request_is_the_local_topic_model_with_a_schema() -> None:
    seen: list[httpx.Request] = []
    await topic.check_topic(QUESTION, "run-1", transport("{}", seen))
    body = json.loads(seen[0].content)
    assert body["model"] == "topic" and "tools" not in body
    assert body["max_tokens"] == topic.MAX_TOKENS
    assert body["response_format"]["json_schema"]["schema"] == topic.SCHEMA


async def test_errors_are_unsure_and_the_question_is_never_logged(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    def slow(req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=req)

    caplog.set_level(logging.DEBUG)
    for t in (
        httpx.MockTransport(slow),
        httpx.MockTransport(lambda _: httpx.Response(500)),
        transport('{"topic": "off"'),
    ):
        assert await topic.check_topic(QUESTION, transport=t) == topic.UNSURE
    monkeypatch.delenv(topic.KEY_VAR)
    assert await topic.check_topic(QUESTION, transport=transport("{}")) == topic.UNSURE
    assert "merger" not in caplog.text and "MODEL_BUSY" in caplog.text
