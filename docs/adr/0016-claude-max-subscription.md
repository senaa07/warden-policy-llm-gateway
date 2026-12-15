# ADR-0016: Claude through the Max subscription instead of the Anthropic API

Status: Accepted

## Context
The user has a Claude Max subscription and wants no API key or per-token bill.

## Decision
A LiteLLM `claude-max` custom provider calls `claude-agent-sdk` with all built-in tools disabled; `CLAUDE_CODE_OAUTH_TOKEN` (from `claude setup-token`) lives only in the gateway container. Models: planner `claude-sonnet-5-5`, judge `claude-haiku-5-5`. Supersedes the dollar-cap parts of ADR-007 with `WARDEN_CLAUDE_MAX_CALLS_PER_5H` / `WARDEN_CLAUDE_MAX_TOKENS_PER_DAY` (exceeding returns 429 `BUDGET_EXCEEDED`).

## Consequences
- No Anthropic API key anywhere; `llm_calls.cost_usd` is 0.
- Tool calling is emulated through a JSON envelope; usage is bounded by subscription limits and our cap.
