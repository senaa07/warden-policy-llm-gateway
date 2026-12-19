"""LiteLLM custom provider that reaches Claude ONLY via the Max subscription (claude-agent-sdk).

Verified against installed claude-agent-sdk 0.2.x `ClaudeAgentOptions`; tools are disabled by:
  - tools=[]                 -> CLI `--tools ""` : no built-in tools at all
  - allowed_tools=[]         -> nothing pre-approved
  - disallowed_tools=["*"]   -> belt and braces deny-all (plus every known built-in by name)
  - mcp_servers={} + strict_mcp_config=True -> no MCP tools, ignore any ambient MCP config
  - setting_sources=[]       -> no user/project settings, skills, hooks or CLAUDE.md
  - max_turns=1, cwd=<fresh empty tmp dir>, no can_use_tool / hooks
Any ToolUseBlock in the stream is still treated as a hard failure (fail closed).
No API key is used: CLAUDE_CODE_OAUTH_TOKEN (from `claude setup-token`) must be set.
"""

import asyncio
import json
import os
import tempfile
import time
from collections.abc import Sequence
from typing import Any

from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    ClaudeSDKError,
    ResultMessage,
    TextBlock,
    ThinkingBlock,
    UserMessage,
    query,
)
from litellm import ModelResponse
from litellm.llms.custom_llm import CustomLLM
from litellm.types.utils import Choices, Message, Usage

from .envelope import EnvelopeError, ParsedReply, parse_envelope, render_tools_prompt
from .errors import GatewayError
from .usage_cap import UsageCap

TIMEOUT_S = 120
_BUILTINS = [
    "*", "Bash", "BashOutput", "KillShell", "Read", "Write", "Edit", "MultiEdit", "NotebookEdit",
    "Glob", "Grep", "WebFetch", "WebSearch", "Task", "TodoWrite", "ExitPlanMode", "Skill",
    "SlashCommand",
]  # fmt: skip
_RATE_HINTS = ("rate limit", "usage limit", "limit reached", "too many requests")


def _text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(p.get("text", "") for p in content if isinstance(p, dict))
    return "" if content is None else str(content)


def _n(u: dict[str, Any], key: str) -> int:
    """Token count from the SDK usage dict; missing or malformed counts as 0."""
    v = u.get(key)
    return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else 0


def _render(messages: Sequence[Any]) -> tuple[str, str]:
    system: list[str] = []
    convo: list[str] = []
    for m in messages:
        role, text = m.get("role"), _text(m.get("content"))
        if role in ("system", "developer"):
            system.append(text)
            continue
        if role == "assistant" and m.get("tool_calls"):
            text += f"\n[tool_calls: {m['tool_calls']}]"
        label = {"assistant": "Assistant", "tool": "Tool result"}.get(str(role), "User")
        convo.append(f"{label}: {text}")
    return "\n\n".join(system), "\n\n".join(convo)


def _options(model: str, system_prompt: str, cwd: str) -> ClaudeAgentOptions:
    return ClaudeAgentOptions(
        model=model,
        system_prompt=system_prompt,
        max_turns=1,
        tools=[],
        allowed_tools=[],
        disallowed_tools=list(_BUILTINS),
        mcp_servers={},
        strict_mcp_config=True,
        setting_sources=[],
        cwd=cwd,
    )


async def _run_once(prompt: str, options: ClaudeAgentOptions) -> tuple[str, list[int]]:
    """Returns the text and [input, output, cache write, cache read] tokens."""
    text: list[str] = []
    tok = [0, 0, 0, 0]
    try:
        async with asyncio.timeout(TIMEOUT_S):
            async for msg in query(prompt=prompt, options=options):
                if isinstance(msg, AssistantMessage):
                    if msg.error == "rate_limit":
                        raise GatewayError(429, "BUDGET_EXCEEDED", "Claude Max rate limit")
                    if msg.error:
                        raise GatewayError(502, "CLAUDE_UPSTREAM_ERROR", msg.error)
                    for b in msg.content:
                        if isinstance(b, TextBlock):
                            text.append(b.text)
                        elif not isinstance(b, ThinkingBlock):  # allowlist: tool/server/result
                            raise GatewayError(502, "CLAUDE_TOOL_USE_FORBIDDEN")
                elif isinstance(msg, UserMessage):  # tool results flowing back => tools ran
                    raise GatewayError(502, "CLAUDE_TOOL_USE_FORBIDDEN")
                elif isinstance(msg, ResultMessage):
                    u = msg.usage if isinstance(msg.usage, dict) else {}
                    tok = [
                        _n(u, "input_tokens"),
                        _n(u, "output_tokens"),
                        _n(u, "cache_creation_input_tokens"),
                        _n(u, "cache_read_input_tokens"),
                    ]
                    if msg.is_error:
                        blob = (msg.result or "").lower()
                        if any(h in blob for h in _RATE_HINTS) or msg.api_error_status == 429:
                            raise GatewayError(429, "BUDGET_EXCEEDED", "Claude Max rate limit")
                        raise GatewayError(502, "CLAUDE_UPSTREAM_ERROR")
    except TimeoutError as e:
        raise GatewayError(502, "CLAUDE_UPSTREAM_ERROR", "timeout") from e
    except ClaudeSDKError as e:  # CLIConnectionError, ProcessError, CLINotFoundError, ...
        raise GatewayError(502, "CLAUDE_UPSTREAM_ERROR", type(e).__name__) from e
    return "".join(text), tok


class ClaudeMaxLLM(CustomLLM):
    def __init__(self, cap: UsageCap | None = None) -> None:
        super().__init__()
        self._cap = cap

    def _usage_cap(self) -> UsageCap:
        if self._cap is None:
            from .hooks import proxy_hooks

            self._cap = proxy_hooks.cap_or_default()
        return self._cap

    async def acompletion(  # type: ignore[override]
        self,
        model: str,
        messages: Sequence[Any],
        model_response: ModelResponse,
        optional_params: Any,
        **_: Any,
    ) -> ModelResponse:
        if not os.environ.get("CLAUDE_CODE_OAUTH_TOKEN"):
            raise GatewayError(
                503, "CLAUDE_AUTH_MISSING", "CLAUDE_CODE_OAUTH_TOKEN not set", dispatched=False
            )
        # defense in depth: re-check even if the route was not recognised by the pre-call hook
        meta = (_.get("litellm_params") or {}).get("metadata") or {}
        if (meta.get("max_conf") or "restricted") not in ("public", "internal"):
            raise GatewayError(
                403, "CONFIDENTIAL_TO_CLOUD", "data may not be sent to Claude", dispatched=False
            )
        await self._usage_cap().check()
        model_id = model.removeprefix("claude-max/")
        tools: list[dict[str, Any]] = list(optional_params.get("tools") or [])
        system, prompt = _render(messages)
        if tools:
            system += render_tools_prompt(tools)
        t0 = time.monotonic()
        tok = [0, 0, 0, 0]
        parsed: ParsedReply | None = None
        text = ""
        with tempfile.TemporaryDirectory(prefix="warden-claude-") as cwd:
            opts = _options(model_id, system, cwd)
            for _attempt in range(2 if tools else 1):
                text, t = await _run_once(prompt, opts)
                tok = [a + b for a, b in zip(tok, t, strict=True)]
                if not tools:
                    break
                try:
                    parsed = parse_envelope(text, tools)
                    break
                except EnvelopeError as e:
                    prompt += (
                        f"\n\nAssistant: {text}\n\nUser: Invalid reply ({e}). Answer ONLY with the "
                        'JSON envelope {"tool_calls":[...]} or {"content": "..."}.'
                    )
            else:
                raise GatewayError(502, "CLAUDE_BAD_ENVELOPE")
        if parsed is None:
            msg = Message(role="assistant", content=text)
            finish = "stop"
        elif parsed["tool_calls"]:
            msg = Message(
                role="assistant",
                content=None,
                tool_calls=[
                    {
                        "id": c["id"],
                        "type": "function",
                        "function": {"name": c["name"], "arguments": json.dumps(c["arguments"])},
                    }
                    for c in parsed["tool_calls"]
                ],
            )
            finish = "tool_calls"
        else:
            msg = Message(role="assistant", content=parsed["content"])
            finish = "stop"
        model_response.choices = [Choices(index=0, message=msg, finish_reason=finish)]
        model_response.model = model_id
        inp, out, cw, cr = tok
        # LiteLLM convention (as for Anthropic): prompt_tokens includes cache writes and reads
        model_response.usage = Usage(
            prompt_tokens=inp + cw + cr,
            completion_tokens=out,
            total_tokens=inp + cw + cr + out,
            cache_creation_input_tokens=cw,
            cache_read_input_tokens=cr,
        )
        model_response._hidden_params["latency_ms"] = int((time.monotonic() - t0) * 1000)
        return model_response


claude_max_llm = ClaudeMaxLLM()
