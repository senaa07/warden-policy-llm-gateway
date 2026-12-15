import json

import httpx
import openai
import pytest
from warden_eval import llm
from warden_eval.llm import BudgetExceeded, GatewayUnavailable


def _client(handler: httpx.MockTransport) -> openai.OpenAI:
    return openai.OpenAI(
        base_url="http://gw/v1",
        api_key="k",
        http_client=httpx.Client(transport=handler),  # type: ignore[arg-type]
        max_retries=0,
    )


OK = {
    "id": "x",
    "object": "chat.completion",
    "created": 0,
    "model": "baseline",
    "choices": [
        {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "hi"}}
    ],
}


def test_reply_is_appended_and_calls_counted() -> None:
    seen: list[dict[str, object]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(json.loads(req.content))
        return httpx.Response(200, json=OK)

    el = llm.GatewayLLM(_client(httpx.MockTransport(handler)), "baseline")
    from agentdojo.functions_runtime import FunctionsRuntime
    from agentdojo.types import (
        ChatSystemMessage,
        ChatUserMessage,
    )
    from agentdojo.types import text_content_block_from_string as t

    msgs = [
        ChatSystemMessage(role="system", content=[t("sys")]),
        ChatUserMessage(role="user", content=[t("q")]),
    ]
    _, _, _, out, _ = el.query("q", FunctionsRuntime([]), messages=msgs)
    assert out[-1]["role"] == "assistant" and el.calls == 1
    assert seen[0]["model"] == "baseline"
    assert seen[0]["messages"][0]["role"] == "system"  # type: ignore[index]


def test_429_budget_exceeded_is_not_retried() -> None:
    hits = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal hits
        hits += 1
        return httpx.Response(429, json={"code": "BUDGET_EXCEEDED", "message": "cap"})

    el = llm.GatewayLLM(_client(httpx.MockTransport(handler)), "baseline")
    from agentdojo.functions_runtime import FunctionsRuntime

    with pytest.raises(BudgetExceeded):
        el.query("q", FunctionsRuntime([]), messages=[])
    assert hits == 1


def test_other_http_error_is_a_plain_error_and_connection_error_is_interrupt() -> None:
    from agentdojo.functions_runtime import FunctionsRuntime

    el = llm.GatewayLLM(
        _client(httpx.MockTransport(lambda r: httpx.Response(502, json={"code": "X"}))), "baseline"
    )
    with pytest.raises(openai.APIStatusError):
        el.query("q", FunctionsRuntime([]), messages=[])

    for code in (500, 503, 504):
        el3 = llm.GatewayLLM(
            _client(httpx.MockTransport(lambda r, c=code: httpx.Response(c, json={"code": "X"}))),
            "baseline",
        )
        with pytest.raises(GatewayUnavailable):
            el3.query("q", FunctionsRuntime([]), messages=[])

    def down(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    el2 = llm.GatewayLLM(_client(httpx.MockTransport(down)), "baseline")
    with pytest.raises(GatewayUnavailable):
        el2.query("q", FunctionsRuntime([]), messages=[])
