from collections.abc import AsyncIterator
from typing import Any

import pytest
from claude_agent_sdk import AssistantMessage, ResultMessage, TextBlock, ToolUseBlock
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


def result(inp: int = 7, out: int = 3) -> ResultMessage:
    return ResultMessage(
        subtype="success", duration_ms=1, duration_api_ms=1, is_error=False, num_turns=1,
        session_id="s", usage={"input_tokens": inp, "output_tokens": out},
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


async def call(tools: list[dict[str, Any]] | None = None) -> ModelResponse:
    opt: dict[str, Any] = {"tools": tools} if tools else {}
    r = await claude_max.ClaudeMaxLLM().acompletion(
        model="claude-max/claude-sonnet-5-5",
        messages=[{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}],
        model_response=ModelResponse(),
        optional_params=opt,
    )
    assert isinstance(r, ModelResponse)
    return r


async def test_plain_text(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = Fake([assistant(TextBlock(text="hello")), result()])
    monkeypatch.setattr(claude_max, "query", fake)
    r = await call()
    assert r.choices[0].message.content == "hello"
    assert (r.usage.prompt_tokens, r.usage.completion_tokens) == (7, 3)
    assert fake.options[0].model == "claude-sonnet-5-5"
    assert "sys" in fake.options[0].system_prompt


async def test_tool_use_forbidden(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = Fake([assistant(TextBlock(text="x"), ToolUseBlock(id="1", name="Bash", input={}))])
    monkeypatch.setattr(claude_max, "query", fake)
    with pytest.raises(GatewayError) as e:
        await call()
    assert (e.value.status, e.value.code) == (502, "CLAUDE_TOOL_USE_FORBIDDEN")


async def test_auth_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN")
    fake = Fake()
    monkeypatch.setattr(claude_max, "query", fake)
    with pytest.raises(GatewayError) as e:
        await call()
    assert (e.value.status, e.value.code) == (503, "CLAUDE_AUTH_MISSING")
    assert fake.options == []


async def test_bad_envelope_twice(monkeypatch: pytest.MonkeyPatch) -> None:
    bad = [assistant(TextBlock(text="nope")), result()]
    fake = Fake(bad, bad)
    monkeypatch.setattr(claude_max, "query", fake)
    with pytest.raises(GatewayError) as e:
        await call(TOOLS)
    assert e.value.code == "CLAUDE_BAD_ENVELOPE"
    assert len(fake.options) == 2


async def test_bad_then_good(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = Fake(
        [assistant(TextBlock(text="nope")), result()],
        [assistant(TextBlock(text='{"tool_calls":[{"name":"f","arguments":{}}]}')), result()],
    )
    monkeypatch.setattr(claude_max, "query", fake)
    r = await call(TOOLS)
    tc = r.choices[0].message.tool_calls
    assert tc[0].function.name == "f"
    assert len(fake.options) == 2


async def test_upstream_error_mapped(monkeypatch: pytest.MonkeyPatch) -> None:
    from claude_agent_sdk import CLIConnectionError

    def boom(*, prompt: str, options: Any) -> AsyncIterator[Any]:
        raise CLIConnectionError("x")

    monkeypatch.setattr(claude_max, "query", boom)
    with pytest.raises(GatewayError) as e:
        await call()
    assert (e.value.status, e.value.code) == (502, "CLAUDE_UPSTREAM_ERROR")


async def test_rate_limit_mapped(monkeypatch: pytest.MonkeyPatch) -> None:
    m = AssistantMessage(content=[TextBlock(text="limit")], model="m", error="rate_limit")
    monkeypatch.setattr(claude_max, "query", Fake([m]))
    with pytest.raises(GatewayError) as e:
        await call()
    assert (e.value.status, e.value.code) == (429, "BUDGET_EXCEEDED")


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
