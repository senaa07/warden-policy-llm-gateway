from collections.abc import AsyncIterator
from typing import Any

import pytest
from claude_agent_sdk import (
    AssistantMessage,
    ResultMessage,
    ServerToolUseBlock,
    TextBlock,
    ToolUseBlock,
    UserMessage,
)
from litellm import ModelResponse
from warden_gateway import claude_max
from warden_gateway.errors import GatewayError

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "f",
            "description": "d",
            "parameters": {"type": "object", "properties": {}, "additionalProperties": False},
        },
    }
]


def result(inp: int = 7, out: int = 3, **extra: Any) -> ResultMessage:
    return ResultMessage(
        subtype="success", duration_ms=1, duration_api_ms=1, is_error=False, num_turns=1,
        session_id="s", usage={"input_tokens": inp, "output_tokens": out, **extra},
    )  # fmt: skip


def assistant(*blocks: Any) -> AssistantMessage:
    return AssistantMessage(content=list(blocks), model="m")


class Fake:
    def __init__(self, *replies: list[Any]) -> None:
        self.replies = list(replies)
        self.options: list[Any] = []
        self.prompts: list[str] = []

    def __call__(self, *, prompt: str, options: Any) -> AsyncIterator[Any]:
        self.options.append(options)
        self.prompts.append(prompt)
        msgs = self.replies.pop(0)

        async def gen() -> AsyncIterator[Any]:
            for m in msgs:
                yield m

        return gen()


@pytest.fixture(autouse=True)
def token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "t")


class FakeCap:
    def __init__(self, exhausted: bool = False) -> None:
        self.exhausted = exhausted
        self.checks = 0

    async def check(self) -> None:
        self.checks += 1
        if self.exhausted:
            raise GatewayError(429, "BUDGET_EXCEEDED", dispatched=False)


async def call(
    tools: list[dict[str, Any]] | None = None,
    meta: dict[str, Any] | None = None,
    cap: Any = None,
) -> ModelResponse:
    opt: dict[str, Any] = {"tools": tools} if tools else {}
    llm = claude_max.ClaudeMaxLLM(cap=cap or FakeCap())  # type: ignore[arg-type]
    r = await llm.acompletion(
        model="claude-max/claude-sonnet-5-5",
        messages=[{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}],
        model_response=ModelResponse(),
        optional_params=opt,
        litellm_params={"metadata": meta if meta is not None else {"max_conf": "public"}},
    )
    assert isinstance(r, ModelResponse)
    return r


async def test_envelope_round_trip(monkeypatch: pytest.MonkeyPatch) -> None:
    # was test_plain_text
    fake = Fake([assistant(TextBlock(text="hello")), result()])
    monkeypatch.setattr(claude_max, "query", fake)
    r = await call()
    assert r.choices[0].message.content == "hello"
    assert (r.usage.prompt_tokens, r.usage.completion_tokens) == (7, 3)
    assert fake.options[0].model == "claude-sonnet-5-5"
    assert "sys" in fake.options[0].system_prompt
    assert (r.usage.cache_creation_input_tokens, r.usage.cache_read_input_tokens) == (0, 0)

    # cache tokens: reported, summed over attempts; missing or malformed count as 0
    fake = Fake(
        [assistant(TextBlock(text="nope")), result(2, 1, cache_creation_input_tokens=1500)],
        [
            assistant(TextBlock(text='{"content": "ok"}')),
            result(1, 1, cache_creation_input_tokens="x", cache_read_input_tokens=500),
        ],
    )
    monkeypatch.setattr(claude_max, "query", fake)
    r = await call(tools=TOOLS)
    assert (r.usage.cache_creation_input_tokens, r.usage.cache_read_input_tokens) == (1500, 500)
    assert (r.usage.prompt_tokens, r.usage.total_tokens) == (2003, 2005)
    assert r.usage.prompt_tokens_details.cached_tokens == 500
    # identical input: identical system prompt bytes, the temp dir is only the cwd
    assert fake.options[0].system_prompt == fake.options[1].system_prompt
    assert "warden-claude-" not in fake.options[0].system_prompt

    # was test_bad_envelope_twice
    bad = [assistant(TextBlock(text="nope")), result()]
    fake = Fake(bad, bad)
    monkeypatch.setattr(claude_max, "query", fake)
    with pytest.raises(GatewayError) as e:
        await call(TOOLS)
    assert e.value.code == "CLAUDE_BAD_ENVELOPE"
    assert len(fake.options) == 2

    # was test_bad_then_good
    fake = Fake(
        [assistant(TextBlock(text="nope")), result()],
        [assistant(TextBlock(text='{"tool_calls":[{"name":"f","arguments":{}}]}')), result()],
    )
    monkeypatch.setattr(claude_max, "query", fake)
    r = await call(TOOLS)
    tc = r.choices[0].message.tool_calls
    assert tc[0].function.name == "f"
    assert len(fake.options) == 2


@pytest.mark.parametrize(
    "msgs",
    [
        [assistant(TextBlock(text="x"), ToolUseBlock(id="1", name="Bash", input={}))],
        [assistant(TextBlock(text="x"), ServerToolUseBlock(id="1", name="web_search", input={}))],
        [assistant(TextBlock(text="x")), UserMessage(content="tool result"), result()],
    ],
    ids=["tool_use", "server_tool_use", "user_message"],
)
async def test_forbidden_content_fails_closed(
    monkeypatch: pytest.MonkeyPatch, msgs: list[Any]
) -> None:
    monkeypatch.setattr(claude_max, "query", Fake(msgs))
    with pytest.raises(GatewayError) as e:
        await call()
    assert (e.value.status, e.value.code) == (502, "CLAUDE_TOOL_USE_FORBIDDEN")


async def test_error_mapping_and_dispatch_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    # was test_upstream_error_mapped
    from claude_agent_sdk import CLIConnectionError

    def boom(*, prompt: str, options: Any) -> AsyncIterator[Any]:
        raise CLIConnectionError("x")

    monkeypatch.setattr(claude_max, "query", boom)
    with pytest.raises(GatewayError) as e:
        await call()
    assert (e.value.status, e.value.code) == (502, "CLAUDE_UPSTREAM_ERROR")

    # was test_rate_limit_mapped
    m = AssistantMessage(content=[TextBlock(text="limit")], model="m", error="rate_limit")
    monkeypatch.setattr(claude_max, "query", Fake([m]))
    with pytest.raises(GatewayError) as e:
        await call()
    assert (e.value.status, e.value.code) == (429, "BUDGET_EXCEEDED")

    # was test_upstream_rate_limit_is_dispatched
    m = AssistantMessage(content=[TextBlock(text="limit")], model="m", error="rate_limit")
    monkeypatch.setattr(claude_max, "query", Fake([m]))
    with pytest.raises(GatewayError) as e:
        await call()
    assert e.value.dispatched is True

    # was test_provider_checks_cap
    fake = Fake()
    monkeypatch.setattr(claude_max, "query", fake)
    with pytest.raises(GatewayError) as e:
        await call(cap=FakeCap(exhausted=True))
    assert e.value.code == "BUDGET_EXCEEDED" and fake.options == []

    # was test_predispatch_refusals_flagged
    monkeypatch.setattr(claude_max, "query", Fake())
    with pytest.raises(GatewayError) as e:
        await call(meta={})
    assert e.value.dispatched is False
    with pytest.raises(GatewayError) as e2:
        await call(cap=FakeCap(exhausted=True))
    assert e2.value.dispatched is False
    monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN")
    with pytest.raises(GatewayError) as e3:
        await call()
    assert e3.value.dispatched is False

    # was test_auth_missing
    monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN", raising=False)
    fake = Fake()
    monkeypatch.setattr(claude_max, "query", fake)
    with pytest.raises(GatewayError) as e:
        await call()
    assert (e.value.status, e.value.code) == (503, "CLAUDE_AUTH_MISSING")
    assert fake.options == []


async def test_options_disable_every_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = Fake([assistant(TextBlock(text="hello")), result()])
    monkeypatch.setattr(claude_max, "query", fake)
    await call()
    o = fake.options[0]
    assert o.tools == []  # --tools "" : no built-in tools exist
    assert o.allowed_tools == []
    assert "*" in o.disallowed_tools
    assert o.mcp_servers == {} and o.strict_mcp_config is True
    assert o.setting_sources == []
    assert o.max_turns == 1
    assert o.can_use_tool is None and not o.hooks
    assert o.cwd and str(o.cwd) not in ("", ".")


@pytest.mark.parametrize("meta", [{}, {"max_conf": "confidential"}, {"max_conf": "restricted"}])
async def test_provider_refuses_confidential_even_if_hook_missed(
    monkeypatch: pytest.MonkeyPatch, meta: dict[str, Any]
) -> None:
    fake = Fake()
    monkeypatch.setattr(claude_max, "query", fake)
    with pytest.raises(GatewayError) as e:
        await call(meta=meta)
    assert (e.value.status, e.value.code) == (403, "CONFIDENTIAL_TO_CLOUD")
    assert fake.options == []


async def test_status_code_propagates_through_litellm(monkeypatch: pytest.MonkeyPatch) -> None:
    import litellm

    monkeypatch.setattr(claude_max, "query", Fake())
    monkeypatch.setattr(claude_max.claude_max_llm, "_cap", FakeCap())
    monkeypatch.setattr(
        litellm,
        "custom_provider_map",
        [{"provider": "claude-max", "custom_handler": claude_max.claude_max_llm}],
    )
    msgs = [{"role": "user", "content": "hi"}]
    kw: dict[str, Any] = {"model": "claude-max/claude-sonnet-5-5", "messages": msgs}
    kw["metadata"] = {"max_conf": "public"}
    monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN")
    with pytest.raises(Exception) as e:
        await litellm.acompletion(**kw)
    assert getattr(e.value, "status_code", None) == 503
    from warden_gateway.hooks import find_gateway_error

    ge = find_gateway_error(e.value)  # litellm keeps the original in the chain
    assert ge is not None and ge.dispatched is False
    assert "CLAUDE_AUTH_MISSING" in str(e.value)

    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "t")
    bad = [assistant(TextBlock(text="nope")), result()]
    monkeypatch.setattr(claude_max, "query", Fake(bad, bad))
    with pytest.raises(Exception) as e2:
        await litellm.acompletion(**kw, tools=TOOLS)
    assert getattr(e2.value, "status_code", None) == 502
    assert "CLAUDE_BAD_ENVELOPE" in str(e2.value)
