# Warden

Warden is a policy-enforcing firewall for AI agents: a Go trusted core in front of Python services (uv workspace), run with docker compose inside Colima with gVisor. See `docs/spec.md` and `docs/adr/`.

Note: `docs/` is stripped from `main` by the release process; it lives on the `dev` branch, so the `docs/` links below only resolve there.

## Prerequisites

- macOS with Homebrew and Docker Desktop (only its `docker` / `docker compose` CLIs are used; it is not modified)
- Ollama running on the host (`curl localhost:11434/api/version`)
- [uv](https://docs.astral.sh/uv/), Go 1.25, and the `claude` CLI (for `claude setup-token`)

## Quickstart

```bash
scripts/setup-colima.sh   # Colima VM + gVisor (runsc); see docs/runbooks/colima-runsc.md, on dev
make env                  # creates .env (override layer; see below)
claude setup-token        # then put the value in .env as CLAUDE_CODE_OAUTH_TOKEN=...
make up                   # starts the stack, then creates the per-role gateway keys
make smoke                # end-to-end check; every line should print PASS
```

`env.example` holds working dev-only defaults, so the stack runs without a `.env`. `.env` is an override layer for secrets and local changes only (later file wins; a blank `KEY=` overrides with an empty string, so only keep lines you mean). Only the `gateway` container receives `CLAUDE_CODE_OAUTH_TOKEN`; without it Claude routes fail closed (`503 CLAUDE_AUTH_MISSING`) and local routes keep working. There is no Anthropic API key anywhere.

`make smoke` makes one real Claude call through your Max subscription. It fills and then restores the `warden:claude:calls` usage-cap set, so real usage history is preserved.

## Service URLs

All ports bind 127.0.0.1 and can be changed with the env vars shown (defaults are the host ports).

| Service | URL | Env var |
|---|---|---|
| api | http://localhost:8000 | `API_HOST_PORT` |
| firewall | http://localhost:18080 | `FIREWALL_HOST_PORT` |
| model-serving | http://localhost:8090 | `MODEL_SERVING_HOST_PORT` |
| LiteLLM gateway | http://localhost:4000 | `GATEWAY_HOST_PORT` |
| Langfuse UI | http://localhost:13000 (login `admin@acme.test` / `LANGFUSE_INIT_USER_PASSWORD`) | `LANGFUSE_HOST_PORT` |

## Gateway keys and errors

`make bootstrap-gateway` (run by `make up`) creates one LiteLLM key per role and writes `LITELLM_KEY_<ROLE>` to `.env.local` (gitignored; falls back to `gateway-keys.local`). Requests to Claude routes must carry `metadata.max_conf` of `public` or `internal`; a missing value is treated as `restricted` and rejected (`CONFIDENTIAL_TO_CLOUD`).

Gateway error bodies are LiteLLM's envelope: the Warden `{code, message}` is nested at `error.provider_specific_fields` (accepted for M0).

## Development

```bash
make test    # python (not integration) + go tests
make lint    # ruff, mypy, go vet, golangci-lint (via go run, pinned)
make down    # stop the stack
```

Integration tests (`uv run pytest -m integration`) need Postgres from `make up-infra && make migrate`. CI (`.github/workflows/ci.yml`) never calls Claude or Ollama (ADR-009).
