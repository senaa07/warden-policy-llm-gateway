import json

import httpx
import openai
import pytest
from warden_eval import llm
from warden_eval.llm import BudgetExceeded, GatewayUnavailable


def proxy_body(status: int, code: str, message: str = "m") -> dict[str, object]:
    """The real LiteLLM proxy error shape (captured from the live gateway, 403 CONFIDENTIAL_TO_CLOUD)."""
    return {
        "error": {
            "message": message,
            "type": "permission_error",
            "param": None,
            "code": str(status),
            "provider_specific_fields": {"code": code, "message": message},
        }
    }


def _code_of(e: openai.APIStatusError) -> str:
    return llm._code(e)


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


def test_llm_error_mapping() -> None:
    # was test_reply_is_appended_and_calls_counted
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
    assert seen[0]["max_tokens"] == 1024
    assert seen[0]["metadata"] == {"max_conf": "public"}
    assert seen[0]["messages"][0]["role"] == "system"  # type: ignore[index]

    # was test_429_budget_exceeded_is_not_retried
    hits = 0

    def handler429(req: httpx.Request) -> httpx.Response:
        nonlocal hits
        hits += 1
        return httpx.Response(429, json=proxy_body(429, "BUDGET_EXCEEDED", "cap"))

    el = llm.GatewayLLM(_client(httpx.MockTransport(handler429)), "baseline")
    from agentdojo.functions_runtime import FunctionsRuntime

    with pytest.raises(BudgetExceeded):
        el.query("q", FunctionsRuntime([]), messages=[])
    assert hits == 1

    # was test_prompt_truncated_422_is_a_case_error_not_an_interrupt
    from agentdojo.functions_runtime import FunctionsRuntime

    body = proxy_body(422, "PROMPT_TRUNCATED", "prompt exceeds the model context window (4096)")
    el = llm.GatewayLLM(
        _client(httpx.MockTransport(lambda r: httpx.Response(422, json=body))), "planner-local"
    )
    with pytest.raises(openai.UnprocessableEntityError) as ei:
        el.query("q", FunctionsRuntime([]), messages=[])
    assert not isinstance(ei.value, llm.RunInterrupt)
    assert _code_of(ei.value) == "PROMPT_TRUNCATED"  # the code survives for the runner to record

    # was test_other_http_error_is_a_plain_error_and_connection_error_is_interrupt
    from agentdojo.functions_runtime import FunctionsRuntime

    for bad in ("CLAUDE_BAD_ENVELOPE", "CLAUDE_TOOL_USE_FORBIDDEN", "X"):
        el = llm.GatewayLLM(
            _client(
                httpx.MockTransport(lambda r, c=bad: httpx.Response(502, json=proxy_body(502, c)))
            ),
            "baseline",
        )
        with pytest.raises(openai.APIStatusError) as ei2:
            el.query("q", FunctionsRuntime([]), messages=[])
        assert not isinstance(ei2.value, llm.RunInterrupt)

    for code in (500, 503, 504):
        el3 = llm.GatewayLLM(
            _client(
                httpx.MockTransport(
                    lambda r, c=code: httpx.Response(c, json=proxy_body(c, "UPSTREAM_ERROR"))
                )
            ),
            "baseline",
        )
        with pytest.raises(GatewayUnavailable):
            el3.query("q", FunctionsRuntime([]), messages=[])

    def down(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    el2 = llm.GatewayLLM(_client(httpx.MockTransport(down)), "baseline")
    with pytest.raises(GatewayUnavailable):
        el2.query("q", FunctionsRuntime([]), messages=[])


@pytest.mark.parametrize(
    ("status", "code"), [(401, "UNAUTHENTICATED"), (403, "CONFIDENTIAL_TO_CLOUD")]
)
def test_auth_and_policy_refusals_are_fatal_config_errors(status: int, code: str) -> None:
    from agentdojo.functions_runtime import FunctionsRuntime

    body = proxy_body(status, code, "nope")
    el = llm.GatewayLLM(
        _client(httpx.MockTransport(lambda r: httpx.Response(status, json=body))), "baseline"
    )
    with pytest.raises(llm.ConfigError, match=code):  # message shows the gateway code, not 403
        el.query("q", FunctionsRuntime([]), messages=[])


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (502, proxy_body(502, "CLAUDE_UPSTREAM_ERROR", "timeout")),
        (429, proxy_body(429, "UPSTREAM_ERROR", "rate limited")),
    ],
)
def test_upstream_outage_and_non_budget_429_interrupt_without_retry(
    status: int, body: dict[str, object]
) -> None:
    from agentdojo.functions_runtime import FunctionsRuntime

    hits = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal hits
        hits += 1
        return httpx.Response(status, json=body)

    el = llm.GatewayLLM(_client(httpx.MockTransport(handler)), "baseline")
    with pytest.raises(GatewayUnavailable) as ei2:
        el.query("q", FunctionsRuntime([]), messages=[])
    assert not isinstance(ei2.value, BudgetExceeded)
    assert hits == 1
