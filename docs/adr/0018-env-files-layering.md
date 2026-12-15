# ADR-0018: env files: env.example defaults + .env overrides

Status: Accepted

## Context
Compose needs many variables. A full `.env` copy goes stale (blank values from an old copy broke langfuse-web).

## Decision
`env.example` is committed and carries working dev-only values (all ports bind 127.0.0.1). `.env` is an override layer for secrets and local changes only. The Makefile uses `docker compose --env-file env.example [--env-file .env]`; the later file wins. `make env` creates a `.env` containing just `CLAUDE_CODE_OAUTH_TOKEN=`.

## Consequences
- The stack runs without a `.env`; new variables arrive via `env.example`.
- Dev secrets are in the repo; acceptable for local-only use, override them for anything else.
- A blank `KEY=` in `.env` overrides the default with an empty string, so delete lines you do not mean to override.
