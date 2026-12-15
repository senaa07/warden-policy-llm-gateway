# ADR-0001: LiteLLM as the LLM gateway

Status: Accepted

## Context
Warden needs one API in front of Claude and local open models, with per-role virtual keys and policy hooks.

## Decision
Use LiteLLM (self-hosted, free). It fronts Claude and the local OpenAI-compatible model-serving endpoint, and its OSS virtual keys carry the per-role model allowlists. Warden policy runs as a LiteLLM hook.

## Consequences
- Alternatives: LangSmith LLM Gateway (beta, paid plans only, excluded by ADR-007); Langfuse AI Gateway (new, MIT; local-model support unverified).
- Error bodies are LiteLLM's envelope; the Warden `{code,message}` sits under `error.provider_specific_fields`.
- Revisit after M6.
