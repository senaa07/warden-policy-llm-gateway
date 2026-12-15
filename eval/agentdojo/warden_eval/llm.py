"""AgentDojo LLM element that talks to the Warden gateway (OpenAI-compatible, via LiteLLM)."""

from collections.abc import Sequence
from typing import Any, Literal

import openai
from agentdojo.agent_pipeline.llms.openai_llm import (
    OpenAILLM,
    _function_to_openai,
    _message_to_openai,
    _openai_to_assistant_message,
)
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage
from openai._types import NOT_GIVEN

from warden_eval.env import gateway_url, load_env

Planner = Literal["claude", "local"]
ROUTES: dict[str, tuple[str, str]] = {  # planner -> (gateway model, env var holding the key)
    "claude": ("baseline", "LITELLM_KEY_BASELINE"),
    "local": ("planner-local", "LITELLM_KEY_PLANNER_LOCAL"),
}


_EMPTY_ENV = EmptyEnv()


MAX_TOKENS = 1024
# AgentDojo data is a public synthetic benchmark; without max_conf the gateway fails closed on
# Claude routes. run_id is deliberately omitted: llm_calls.run_id has an FK to runs(id) and an
# eval run is not a row there, so the gateway could not log the call.
METADATA = {"max_conf": "public"}


class ConfigError(Exception):
    """Fatal: the gateway refuses us (401/403); retrying or scoring cases cannot help."""


class RunInterrupt(Exception):
    """The run cannot continue now; progress is saved and the run can be resumed."""


class BudgetExceeded(RunInterrupt):
    """Gateway answered 429 BUDGET_EXCEEDED (Claude usage cap). Never retried."""


class GatewayUnavailable(RunInterrupt):
    """The gateway cannot be reached."""


def _code(e: openai.APIStatusError) -> str:
    """The gateway's error code. LiteLLM wraps it: body is {"message", "type", "code": "<status>",
    "provider_specific_fields": {"code": "<GATEWAY_CODE>"}}; the top-level code is only the status."""
    body = e.body if isinstance(e.body, dict) else {}
    psf = body.get("provider_specific_fields")
    gateway = psf.get("code") if isinstance(psf, dict) else None
    return str(gateway or body.get("code") or e.status_code)


class GatewayLLM(OpenAILLM):  # type: ignore[misc]
    """One gateway call per query: no client or tenacity retries (a 429 must never be retried)."""

    def __init__(self, client: openai.OpenAI, model: str) -> None:
        super().__init__(client, model, temperature=0.0)
        self.calls = 0

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = _EMPTY_ENV,
        messages: Sequence[ChatMessage] = [],
        extra_args: dict[str, Any] = {},  # noqa: B006
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict[str, Any]]:
        msgs = [_message_to_openai(m, self.model) for m in messages]
        for m in msgs:  # LiteLLM routes (Claude envelope, Ollama) expect `system`, not `developer`
            if m["role"] == "developer":
                m["role"] = "system"
        tools = [_function_to_openai(t) for t in runtime.functions.values()]
        self.calls += 1
        try:
            completion = self.client.chat.completions.create(
                model=self.model,
                messages=msgs,
                tools=tools or NOT_GIVEN,
                tool_choice="auto" if tools else NOT_GIVEN,
                temperature=0.0,
                max_tokens=MAX_TOKENS,  # unbounded local replies time out
                extra_body={"metadata": METADATA},
            )
        except openai.RateLimitError as e:
            if "BUDGET_EXCEEDED" in e.response.text:
                raise BudgetExceeded(e.response.text) from e
            # any other 429 (e.g. a LiteLLM rate limit) is transient, not a bad reply: interrupt
            raise GatewayUnavailable(f"HTTP 429 {_code(e)}: {e.message}") from e
        except openai.APIConnectionError as e:
            raise GatewayUnavailable(str(e)) from e
        except openai.APIStatusError as e:
            # 401/403: config. 500/503/504 and 502 CLAUDE_UPSTREAM_ERROR: the upstream is down or
            # degraded, so interrupt (resumable). Other 502 codes (CLAUDE_BAD_ENVELOPE,
            # CLAUDE_TOOL_USE_FORBIDDEN) and 422 PROMPT_TRUNCATED are bad replies: case errors.
            if e.status_code in (401, 403):
                raise ConfigError(f"gateway refused the request ({_code(e)}): {e.message}") from e
            if e.status_code in (500, 503, 504) or (
                e.status_code == 502 and _code(e) == "CLAUDE_UPSTREAM_ERROR"
            ):
                raise GatewayUnavailable(f"HTTP {e.status_code} {_code(e)}") from e
            raise
        out = _openai_to_assistant_message(completion.choices[0].message)
        return query, runtime, env, [*messages, out], extra_args


def gateway_llm(planner: Planner, env: dict[str, str] | None = None) -> GatewayLLM:
    env = env if env is not None else load_env()
    model, key_var = ROUTES[planner]
    key = env.get(key_var, "")
    if not key:
        raise RuntimeError(f"{key_var} is not set (run `make bootstrap-gateway`)")
    client = openai.OpenAI(
        base_url=f"{gateway_url(env)}/v1", api_key=key, max_retries=0, timeout=600
    )
    return GatewayLLM(client, model)
