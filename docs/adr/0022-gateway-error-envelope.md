# ADR-0022: gateway error envelope

Status: Accepted

## Context
Warden errors are `{code, message}`. LiteLLM wraps every error in its own OpenAI-style envelope and does not pass custom top-level bodies through.

## Decision
Clients of the gateway see LiteLLM's envelope, with Warden's `{code, message}` under `error.provider_specific_fields` (for example `BUDGET_EXCEEDED`, `TOOLS_NOT_ALLOWED`). M1 clients parse that location rather than the top level.

## Consequences
- Clients need one small parser for the gateway; other services return the plain Warden shape.
- A LiteLLM upgrade could move the field; the smoke test asserts the codes and will catch it.
