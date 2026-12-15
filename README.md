# Warden

Warden is a policy-enforcing firewall for AI agents: a Go trusted core in front of Python services, run with docker compose.

See docs/spec.md.

## Observability and gateway (one-time host step)

Langfuse (UI at `http://localhost:${LANGFUSE_HOST_PORT:-13000}`, login `admin@acme.test` / `LANGFUSE_INIT_USER_PASSWORD`) and the LiteLLM gateway (`:${GATEWAY_HOST_PORT:-4000}`) start with `make up`.

Claude is reached only through the Max subscription. On the host run `claude setup-token` and put the value in `.env` as `CLAUDE_CODE_OAUTH_TOKEN` (only the `gateway` container receives it; never commit it). Without it, Claude routes fail closed (`503 CLAUDE_AUTH_MISSING`) and local routes keep working.

`make bootstrap-gateway` creates one LiteLLM key per role and writes `LITELLM_KEY_<ROLE>` to `.env.local` (gitignored; falls back to `gateway-keys.local`). Gateway error bodies are LiteLLM's envelope; the Warden `{code,message}` is at `error.provider_specific_fields`.
