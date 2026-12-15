# M0 Foundations Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `make up` brings the whole Warden dev stack up inside Colima (Postgres+pgvector, Redis, MinIO, Langfuse v3, LiteLLM gateway with a Claude-Max provider, model-serving, firewall and api skeletons), migrations apply, both Go and Python emit Langfuse traces, and the Claude usage cap rejects over-cap requests.

**Architecture:** uv workspace for all Python (shared `warden-common` lib + three services); one Go module for the firewall; one `docker-compose.yml`; plain-SQL migrations via dbmate; Ollama runs natively on macOS. Every later milestone builds on these skeletons.

**Tech Stack:** Go 1.25 (stdlib `net/http` ServeMux, `pgx/v5`, `go-redis/v9`, `golang-jwt/v5`, `prometheus/client_golang`, OpenTelemetry OTLP/HTTP), Python 3.12 + uv (FastAPI, pydantic-settings, httpx, PyJWT, langfuse, redis, asyncpg, litellm, claude-agent-sdk, pytest, respx, ruff, mypy), Docker Compose on Colima with gVisor `runsc`, dbmate, Langfuse v3.

**Spec:** `docs/superpowers/specs/2026-12-14-warden-design.md` (design) and `docs/spec.md` (PRD). Read design sections 3, 5, 7.5, 8, 9, 11 before starting.

## Global Constraints

- Branch: all M0 work on `feature/m0-foundations` cut from `dev`; merge `--no-ff` into `dev`, then release with `scripts/release.sh` (main holds code only — `docs/` never lands on `main`). Never force-push `main`.
- Never delete or clean anything outside the repo folder; ask the user before any cleanup (images, volumes, caches) even inside it.
- Commits: conventional messages, git author = the user's configured identity; **no `Co-Authored-By: Claude` line**.
- Python: **uv only** (`uv add`, `uv sync`, `uv run`); Python `>=3.12`; ruff (line length 100) + mypy `--strict` on `libs/` and `services/`.
- Go: `go 1.25`, module path `github.com/senaa07/warden/firewall`; `go vet` + `golangci-lint` clean.
- No Anthropic API key anywhere. Claude is reached only via `claude-agent-sdk` with `CLAUDE_CODE_OAUTH_TOKEN`, held **only** by the `gateway` container.
- Docker context for all `make` targets: `colima` (`DOCKER_CONTEXT=colima` exported in the Makefile).
- Ollama runs on the host; containers reach it at `http://host.lima.internal:11434` (env `OLLAMA_BASE_URL`; verify in Task 2).
- Service-to-service auth: HS256 JWT, `iss`=`sub`=caller service name, `aud`=callee service name, `exp` = now+60 s, verify leeway 5 s; header `Authorization: Bearer <jwt>`; secret env `WARDEN_SERVICE_SECRET`.
- Error body shape everywhere: `{"code": "<UPPER_SNAKE>", "message": "<human text>"}`.
- Claude usage caps: env `WARDEN_CLAUDE_MAX_CALLS_PER_5H` (default `50`), `WARDEN_CLAUDE_MAX_TOKENS_PER_DAY` (default `500000`); exceeding → HTTP 429 `{"code":"BUDGET_EXCEEDED"}`.
- Claude model ids: planner `claude-sonnet-5-5`, judge `claude-haiku-5-5`.
- Every image pinned by tag in M0 (digest pinning arrives in M4); every compose service has a healthcheck.

## Review Focus

1. **Ollama not running on the host** → model-serving `/readyz` returns 503 `OLLAMA_UNAVAILABLE` within 2 s and `/v1/chat/completions` returns 503 with that code, never hangs. (Test in Task 7.)
2. **Claude subscription token missing or invalid** → gateway answers 503 `CLAUDE_AUTH_MISSING` / 502 `CLAUDE_UPSTREAM_ERROR`, never a stack trace. (Test in Task 8.)
3. **Claude attempts a tool use** despite tools being disabled → provider fails closed with `CLAUDE_TOOL_USE_FORBIDDEN`, returns no content. (Test in Task 8.)
4. **Tool-call emulation gets non-JSON or wrong-shape output** → exactly one retry, then 502 `CLAUDE_BAD_ENVELOPE`. (Test in Task 8.)
5. **Services start before migrations finish** → compose `depends_on: migrate: condition: service_completed_successfully`; firewall `/readyz` also checks `SELECT 1 FROM policy_decisions LIMIT 0` and returns 503 `SCHEMA_MISSING` if the table is absent. (Test in Task 5.)

---

## File Structure

```
Makefile                         # up, down, logs, migrate, test, lint, smoke, check-runtime, fmt
docker-compose.yml               # all services (Task 3, extended by 5–9)
.env.example                     # every env var with a comment
pyproject.toml                   # uv workspace root + ruff/mypy/pytest config
go.work                          # use ./firewall
scripts/setup-colima.sh          # Colima VM + runsc install + runtime registration
scripts/check-runtime.sh         # proves runsc works
scripts/smoke.sh                 # M0 exit criteria end to end
infra/postgres/init/01-dbs.sql   # creates databases litellm, langfuse
db/migrations/20261214000001_init.sql   # spec §14 schema + design §5.4 additions
libs/warden_common/              # settings, service tokens, errors, tracing helpers
services/api/                    # FastAPI skeleton
services/model_serving/          # FastAPI skeleton → Ollama
services/gateway/                # LiteLLM config + warden_gateway package (provider, hooks) + Dockerfile
firewall/                        # Go module: cmd/firewall, internal/{config,auth,httpx,telemetry,health}
docs/adr/                        # ADR-001 … ADR-016
.github/workflows/ci.yml
README.md
```

---
### Task 1: Repo skeleton, workspaces, Makefile

**Files:**
- Create: `pyproject.toml`, `go.work`, `firewall/go.mod`, `Makefile`, `.env.example`, `.editorconfig`, `README.md` (stub: one paragraph + "see docs/spec.md"), `libs/warden_common/pyproject.toml`, `libs/warden_common/src/warden_common/__init__.py`, `libs/warden_common/tests/test_smoke.py`, `firewall/internal/version/version.go`, `firewall/internal/version/version_test.go`
- Modify: `.gitignore` (add `.venv/`, `bin/`, `.ruff_cache/`, `.mypy_cache/`, `coverage.out`)

**Interfaces:**
- Produces: workspace members list `["libs/warden_common", "services/api", "services/model_serving", "services/gateway"]` (later tasks add their dirs); `make test` = `uv run pytest -m "not integration"` + `cd firewall && go test ./...`; `make lint` = `uv run ruff check . && uv run ruff format --check . && uv run mypy libs services && cd firewall && go vet ./... && golangci-lint run`; `make fmt`.
- Produces: `version.Version string` (Go, set via `-ldflags`, default `"dev"`); `warden_common.__version__ = "0.0.0"`.

- [ ] **Step 1:** `git checkout dev && git checkout -b feature/m0-foundations`
- [ ] **Step 2: Write failing tests** — `libs/warden_common/tests/test_smoke.py::test_version` asserts `warden_common.__version__ == "0.0.0"`; `firewall/internal/version/version_test.go::TestVersionDefault` asserts `Version == "dev"`.
- [ ] **Step 3:** Run `uv run pytest libs/warden_common -q` → FAIL (package missing); `cd firewall && go test ./...` → FAIL.
- [ ] **Step 4:** Create the root `pyproject.toml` as a uv workspace (`[tool.uv.workspace] members = [...]`, only `libs/warden_common` for now; dev deps via `uv add --dev pytest pytest-asyncio respx ruff mypy`), `[tool.pytest.ini_options]` with `markers = ["integration: needs the compose stack"]` and `asyncio_mode = "auto"`. Create the lib package (hatchling build, `src/` layout), `firewall/go.mod` (`go 1.25`), `go.work`, and the Makefile targets above (Makefile starts with `export DOCKER_CONTEXT := colima`).
- [ ] **Step 5:** Run `make test` → both PASS; `make lint` → clean.
- [ ] **Step 6: Commit** `chore: scaffold uv workspace, go module, makefile`

### Task 2: Colima + gVisor runtime setup

**Files:**
- Create: `scripts/setup-colima.sh`, `scripts/check-runtime.sh`, `docs/runbooks/colima-runsc.md`

**Interfaces:**
- Produces: Docker context `colima` whose daemon lists runtime `runsc`; `make check-runtime` exits 0 only if `docker run --rm --runtime=runsc alpine:3.20 dmesg` output contains `gVisor`, and `host.lima.internal:11434` answers `GET /api/version` from inside a container.

- [ ] **Step 1:** Write `scripts/check-runtime.sh` (bash, `set -euo pipefail`) performing the two checks above, printing `runsc: ok` / `ollama-from-vm: ok` or a clear failure line and exiting non-zero. Run it → FAIL (no colima).
- [ ] **Step 2:** Write `scripts/setup-colima.sh`, idempotent: `brew install colima docker docker-compose` if missing; `colima start --vm-type vz --cpu 8 --memory 24 --disk 60 --mount-type virtiofs` (values overridable by env `COLIMA_CPU`, `COLIMA_MEMORY`, `COLIMA_DISK`); inside the VM via `colima ssh --`: install gVisor `runsc` + `containerd-shim-runsc-v1` from the official apt repo (`https://storage.googleapis.com/gvisor/releases release main`), run `sudo runsc install`, `sudo systemctl restart docker`. Must be safe to re-run.
- [ ] **Step 3:** Ensure Ollama is serving on the host (`ollama serve` or the app) and run `./scripts/setup-colima.sh && make check-runtime` → both lines `ok`. If `host.lima.internal` does not resolve, record the working address in `.env.example` (`OLLAMA_BASE_URL`) and in the runbook.
- [ ] **Step 4:** Runbook: prerequisites, the two commands, how to switch back to Docker Desktop (`docker context use desktop-linux`), troubleshooting (runsc not listed → restart docker in VM).
- [ ] **Step 5: Commit** `chore: colima + gvisor runtime setup scripts`

### Task 3: Compose infra — Postgres (pgvector), Redis, MinIO

**Files:**
- Create: `docker-compose.yml`, `infra/postgres/init/01-dbs.sql`, `infra/minio/init.sh`
- Modify: `.env.example`, `Makefile` (`up-infra`, `up`, `down`, `logs`, `ps`)

**Interfaces:**
- Produces: compose services `postgres` (image `pgvector/pgvector:pg16`, db `warden`, user `warden`), `redis` (`redis:7-alpine`), `minio` (`minio/minio`, pinned release tag) + one-shot `minio-init` (`minio/mc`) creating buckets `warden-values`, `warden-policies`, `warden-sandbox-logs`, `langfuse`; networks `core`, `toolnet` (`internal: true`), `egress`; named volumes `pgdata`, `redisdata`, `miniodata`.
- Produces env vars: `POSTGRES_PASSWORD`, `WARDEN_DATABASE_URL=postgres://warden:${POSTGRES_PASSWORD}@postgres:5432/warden?sslmode=disable`, `REDIS_URL=redis://redis:6379/0`, `MINIO_ROOT_USER`, `MINIO_ROOT_PASSWORD`, `S3_ENDPOINT=http://minio:9000`.

- [ ] **Step 1:** Write `01-dbs.sql` creating databases `litellm` and `langfuse` owned by `warden`. Write compose with healthchecks (`pg_isready`, `redis-cli ping`, `mc ready local`), only `postgres:5432`, `minio:9001` (console) published to `127.0.0.1`.
- [ ] **Step 2:** Run `make up-infra && docker compose ps` → all `healthy`, `minio-init` exited 0; `docker compose exec postgres psql -U warden -lqt | cut -d'|' -f1` lists `warden`, `litellm`, `langfuse`.
- [ ] **Step 3: Commit** `feat(infra): postgres+pgvector, redis, minio in compose`

### Task 4: Database schema migration

**Files:**
- Create: `db/migrations/20261214000001_init.sql`, `libs/warden_common/tests/integration/test_schema.py`
- Modify: `docker-compose.yml` (one-shot `migrate` service: `ghcr.io/amacneil/dbmate:2`, `DATABASE_URL=${WARDEN_DATABASE_URL}`, command `--wait up`, mounts `./db:/db`), `Makefile` (`migrate`, `migrate-new NAME=`)

**Interfaces:**
- Produces: the full spec §14 schema verbatim (extensions, enums, all tables, trigger, indexes), plus design §5.4 / §7.4 additions:
  - `agents.allow_local_fallback BOOLEAN NOT NULL DEFAULT FALSE`
  - `tool_calls.executor TEXT NOT NULL DEFAULT 'sandbox' CHECK (executor IN ('sandbox','external'))`
  - `tool_calls.approval_id TEXT` (no FK — `approvals` references `tool_calls`; FK added after `approvals` is created)
  - `user_sessions (id TEXT PRIMARY KEY, principal_id TEXT NOT NULL REFERENCES principals(id), created_at TIMESTAMPTZ NOT NULL DEFAULT now(), expires_at TIMESTAMPTZ NOT NULL)`
  - `eval_runs`: add `asr_oracle_approver NUMERIC(5,4)`, `asr_approve_all NUMERIC(5,4)`, `asr_approval_as_block NUMERIC(5,4)`, `sample TEXT NOT NULL DEFAULT 'full'`
  - `llm_calls`: replace the check with `CHECK (provider IN ('ollama','claude-max') AND cost_usd = 0)` (design §7.5: no per-call spend); `runs.cost_usd` kept, always 0
  - `policy_decisions`: the append-only trigger also on `TRUNCATE` (statement-level trigger `policy_decisions_no_truncate`)
- `-- migrate:down` section drops everything in reverse order.

- [ ] **Step 1: Write the failing integration test** `test_schema.py` (marked `integration`, connects with `asyncpg` to `WARDEN_DATABASE_URL` but host `localhost`):
  - `test_extensions`: `SELECT extname FROM pg_extension` ⊇ `{"vector","pgcrypto"}`
  - `test_all_tables_exist`: `information_schema.tables` (schema `public`) ⊇ every table in spec §14 + `user_sessions`
  - `test_policy_decisions_append_only`: insert principal/agent/bundle/run/decision fixtures in a transaction, then `UPDATE policy_decisions SET effect='allow'` raises `asyncpg.RaiseError` whose message contains `append-only`; same for `DELETE`; `TRUNCATE policy_decisions` raises too
  - `test_llm_calls_cost_must_be_zero`: inserting `provider='ollama', cost_usd=0.01` raises `CheckViolationError`; `provider='anthropic'` raises `CheckViolationError`
  - `test_values_requires_content`: inserting a value with both `inline_content` and `content_uri` NULL raises `CheckViolationError`
  - Each test runs inside a transaction that is rolled back (no state left behind).
- [ ] **Step 2:** `uv add --package warden-common --dev asyncpg` ; run `uv run pytest -m integration libs/warden_common/tests/integration -q` → FAIL (tables missing).
- [ ] **Step 3:** Write the migration; wire the `migrate` service.
- [ ] **Step 4:** `make migrate && uv run pytest -m integration libs/warden_common/tests/integration -q` → PASS. Also `docker compose run --rm migrate rollback && make migrate` succeeds (down section is valid).
- [ ] **Step 5: Commit** `feat(db): initial warden schema migration`

### Task 5: Go firewall skeleton (S0 auth, health, metrics)

**Files:**
- Create: `firewall/cmd/firewall/main.go`, `firewall/internal/config/config.go`, `firewall/internal/auth/servicetoken.go`, `firewall/internal/auth/servicetoken_test.go`, `firewall/internal/httpx/errors.go`, `firewall/internal/health/health.go`, `firewall/internal/health/health_test.go`, `firewall/Dockerfile`
- Modify: `docker-compose.yml` (service `firewall`, networks `core` + `toolnet`, depends on `migrate` completed, `postgres`/`redis` healthy; port `127.0.0.1:8080`)

**Interfaces:**
- Produces (Go):
  - `config.Load() (config.Config, error)` — fields `DatabaseURL, RedisURL, ServiceSecret, ListenAddr (":8080"), MetricsAddr (":9090"), LangfuseHost, LangfusePublicKey, LangfuseSecretKey`; missing `DatabaseURL`/`ServiceSecret` → error.
  - `auth.Verifier{Secret []byte, Audience string, Now func() time.Time}`; `func (v Verifier) Verify(raw string) (caller string, err error)`; `func (v Verifier) Middleware(next http.Handler) http.Handler` — on failure writes 401 `{"code":"UNAUTHENTICATED","message":...}`; on success puts caller in context, read by `auth.Caller(ctx) string`.
  - `auth.Mint(secret []byte, caller, audience string, now time.Time) (string, error)` (used by tests and the CLI later).
  - `httpx.WriteError(w http.ResponseWriter, status int, code, msg string)`, `httpx.WriteJSON(w, status int, v any)`.
  - `health.Checker{DB *pgxpool.Pool, Redis *redis.Client}`; handlers `/healthz` (always 200 `{"status":"ok"}`), `/readyz` (200 or 503 with code `DB_UNAVAILABLE` | `REDIS_UNAVAILABLE` | `SCHEMA_MISSING`, each check with 1 s timeout).
  - Routes: `GET /healthz`, `GET /readyz` (unauthenticated); `GET /v1/whoami` (authenticated, returns `{"caller": "<sub>"}`); metrics on `MetricsAddr` `/metrics`.

- [ ] **Step 1: Write failing tests** `servicetoken_test.go` (table-driven `TestVerify`): valid token from `Mint(..., "api", "firewall", now)` → caller `"api"`; wrong audience → err; expired (minted at now−66 s) → err; minted at now−64 s → ok (5 s leeway); wrong secret → err; `alg: none` token → err; missing header via `Middleware` → 401 and body `code == "UNAUTHENTICATED"`. `health_test.go::TestReadyzSchemaMissing` uses an interface seam (`type pinger interface{ Ping(ctx) error; SchemaOK(ctx) error }`) with a fake returning a schema error → 503 `SCHEMA_MISSING`.
- [ ] **Step 2:** `cd firewall && go test ./...` → FAIL.
- [ ] **Step 3:** Implement. `golang-jwt/v5` with `jwt.WithValidMethods([]string{"HS256"})`, `jwt.WithAudience`, `jwt.WithLeeway(5*time.Second)`, `jwt.WithTimeFunc(v.Now)`. `SchemaOK` = `SELECT 1 FROM policy_decisions LIMIT 0`. Graceful shutdown on SIGTERM (10 s).
- [ ] **Step 4:** `go test ./... && go vet ./...` → PASS.
- [ ] **Step 5:** Dockerfile: `golang:1.25` build stage (`CGO_ENABLED=0`, `-ldflags "-X .../version.Version=$GIT_SHA"`), runtime `gcr.io/distroless/static-debian12:nonroot`. `docker compose up -d --build firewall && curl -sf localhost:8080/readyz` → `{"status":"ok"}`.
- [ ] **Step 6: Commit** `feat(firewall): go skeleton with service-token auth, health, metrics`

### Task 6: `warden-common` lib + api skeleton

**Files:**
- Create: `libs/warden_common/src/warden_common/{settings.py,service_token.py,errors.py,tracing.py}`, `libs/warden_common/tests/{test_service_token.py,test_tracing_mask.py}`, `services/api/pyproject.toml`, `services/api/src/warden_api/{__init__.py,main.py,firewall_client.py}`, `services/api/tests/test_api.py`, `services/api/Dockerfile`
- Modify: root `pyproject.toml` (workspace member), `docker-compose.yml` (service `api`, port `127.0.0.1:8000`)

**Interfaces:**
- Produces (Python):
  - `warden_common.settings.CommonSettings(BaseSettings)` — `service_name: str`, `service_secret: SecretStr` (env `WARDEN_SERVICE_SECRET`), `database_url`, `redis_url`, `langfuse_host`, `langfuse_public_key`, `langfuse_secret_key`.
  - `warden_common.service_token.mint(secret: str, caller: str, audience: str, now: datetime | None = None) -> str` and `verify(token: str, secret: str, audience: str, now: datetime | None = None) -> str` (returns caller; raises `warden_common.errors.Unauthenticated`). Same claims/leeway as Go (Global Constraints) — the Go and Python implementations must interoperate.
  - `warden_common.errors.WardenError(code: str, message: str, status: int)`; subclasses `Unauthenticated` (401). `install_error_handlers(app: FastAPI) -> None` renders the standard error body.
  - `warden_common.tracing.mask_value(data: Any) -> Any` — the Langfuse `mask` callback: recursively replaces any dict that has `"confidentiality" in {"confidential","restricted"}` and a `"content"` key with the same dict where `content="[masked]"`; strings matching `sk-…`, `Bearer …`, or a JWT pattern are replaced with `"[secret]"`. `get_langfuse() -> Langfuse` (singleton, `mask=mask_value`).
  - `warden_api.firewall_client.FirewallClient(base_url: str, secret: str)`; `async whoami(traceparent: str | None = None) -> str`.
  - api routes: `GET /healthz`; `GET /readyz` (Postgres, Redis, firewall `/readyz`); `POST /v1/debug/trace` → creates a Langfuse trace `m0-smoke`, calls `firewall.whoami` passing the W3C `traceparent` of the current span, returns `{"trace_id": ..., "firewall_caller": "api"}`.

- [ ] **Step 1: Write failing tests**
  - `test_service_token.py`: round-trip returns `"api"`; wrong audience raises `Unauthenticated`; `now`+66 s raises; `now`+64 s ok; tampered signature raises; **interop**: a hard-coded token string produced by Go `auth.Mint(secret="test-secret", "api", "firewall", 2026-12-14T00:00:00Z)` verifies in Python with `now` = that time + 10 s (generate the fixture by running a tiny Go test with `-run TestPrintFixture -v` and paste it; keep that Go test, it asserts the fixture is still what `Mint` produces).
  - `test_tracing_mask.py`: `mask_value({"content":"x","confidentiality":"confidential"})["content"] == "[masked]"`; `internal` left intact; nested lists handled; `"Bearer abc.def.ghi"` → `"[secret]"`.
  - `test_api.py` (respx mocks firewall): `/healthz` 200; `/readyz` 503 with `code == "FIREWALL_UNAVAILABLE"` when the firewall mock returns 503; `/v1/debug/trace` returns `firewall_caller == "api"` and the mocked request carried an `Authorization: Bearer` header that `verify(..., audience="firewall")` accepts.
- [ ] **Step 2:** Run `uv run pytest libs services/api -q` → FAIL.
- [ ] **Step 3:** Implement (`uv add --package warden-common pydantic-settings pyjwt langfuse httpx fastapi`; `uv add --package warden-api uvicorn asyncpg redis warden-common` as workspace dep). Langfuse is optional at unit-test time: `get_langfuse()` returns a no-op client when keys are unset.
- [ ] **Step 4:** `uv run pytest libs services/api -q && make lint` → PASS.
- [ ] **Step 5:** Dockerfile: `ghcr.io/astral-sh/uv:python3.12-bookworm-slim`, `uv sync --frozen --package warden-api --no-dev`, non-root user, `uvicorn warden_api.main:app --host 0.0.0.0 --port 8000`. `docker compose up -d --build api && curl -sf localhost:8000/healthz`.
- [ ] **Step 6: Commit** `feat(api): common lib (service tokens, masking) and api skeleton`

### Task 7: Model-serving skeleton (passthrough to Ollama)

**Files:**
- Create: `services/model_serving/pyproject.toml`, `services/model_serving/src/warden_model_serving/{__init__.py,main.py,ollama.py}`, `services/model_serving/tests/test_serving.py`, `services/model_serving/Dockerfile`
- Modify: root `pyproject.toml`, `docker-compose.yml` (service `model-serving`, network `core`, `extra_hosts: ["host.lima.internal:host-gateway"]` only if Task 2 found it necessary)

**Interfaces:**
- Produces: `OllamaClient(base_url: str, timeout_s: float = 120.0)` with `async version() -> str` (2 s timeout), `async chat(body: dict) -> dict`, `async embeddings(body: dict) -> dict` (forward to Ollama's `/v1/chat/completions` and `/v1/embeddings`). Routes: `GET /healthz`, `GET /readyz` (calls `version()`), `POST /v1/chat/completions`, `POST /v1/embeddings` — both require `Authorization: Bearer ${MODEL_SERVING_TOKEN}` (static token; LiteLLM is the only client) else 401 `UNAUTHENTICATED`. Streaming (`"stream": true`) → 400 `STREAMING_NOT_SUPPORTED` in M0. The registry, pinning, queue and metrics come in M0.5; this task leaves `# M0.5:` markers only where the registry check will go.

- [ ] **Step 1: Write failing tests** (respx mocks `http://ollama:11434`): `test_chat_passthrough` (body forwarded unchanged, response returned unchanged); `test_missing_token_401`; `test_readyz_ollama_down` (mock raises `httpx.ConnectError`) → 503 `OLLAMA_UNAVAILABLE` and the call completes in < 2.5 s; `test_chat_ollama_down` → 503 `OLLAMA_UNAVAILABLE`; `test_stream_rejected` → 400.
- [ ] **Step 2:** `uv run pytest services/model_serving -q` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Tests PASS; container builds; with host Ollama running, `curl -s -H "Authorization: Bearer $MODEL_SERVING_TOKEN" localhost:8090/v1/chat/completions -d '{"model":"llama3.1:latest","messages":[{"role":"user","content":"say ok"}]}'` (exec into the network or publish `127.0.0.1:8090`) returns a completion.
- [ ] **Step 5: Commit** `feat(model-serving): ollama passthrough skeleton`

### Task 8: Gateway package — Claude-Max provider and policy hooks (unit level)

**Files:**
- Create: `services/gateway/pyproject.toml`, `services/gateway/src/warden_gateway/{__init__.py,claude_max.py,envelope.py,usage_cap.py,hooks.py,llm_calls.py}`, `services/gateway/tests/{test_envelope.py,test_claude_max.py,test_usage_cap.py,test_hooks.py}`
- Modify: root `pyproject.toml`

**Interfaces:**
- Produces:
  - `envelope.render_tools_prompt(tools: list[dict]) -> str` — appends to the system prompt: the OpenAI tool schemas as JSON and the instruction to answer **only** with `{"tool_calls":[{"name": str, "arguments": object}]}` or `{"content": str}`.
  - `envelope.parse_envelope(text: str, tools: list[dict]) -> ParsedReply` where `ParsedReply = {"content": str | None, "tool_calls": list[{"id": str, "name": str, "arguments": dict}]}`; strips one surrounding ```json fence; raises `EnvelopeError` on non-JSON, both/neither keys, unknown tool name, or arguments failing the tool's JSON schema (`jsonschema`).
  - `claude_max.ClaudeMaxLLM(litellm.CustomLLM)` with `async acompletion(self, model, messages, ..., optional_params, ...) -> litellm.ModelResponse`. Calls `claude_agent_sdk.query(prompt=<rendered conversation>, options=ClaudeAgentOptions(model=<model id after "claude-max/">, system_prompt=<system + tools prompt>, max_turns=1, allowed_tools=[], disallowed_tools=["*"], mcp_servers={}, setting_sources=[], cwd=<empty tmp dir>))`. **Verify the installed SDK's option names** (`uv run python -c "import claude_agent_sdk, inspect; print(inspect.signature(claude_agent_sdk.ClaudeAgentOptions))"`) and use whichever fields disable all built-in tools; record the choice in a module docstring. Wrapped in `asyncio.timeout(120)`.
  - Fail-closed rules: any `ToolUseBlock` in the stream → raise `GatewayError(502, "CLAUDE_TOOL_USE_FORBIDDEN")`; `CLAUDE_CODE_OAUTH_TOKEN` unset → `GatewayError(503, "CLAUDE_AUTH_MISSING")` before calling the SDK; SDK `CLIConnectionError`/process errors → `GatewayError(502, "CLAUDE_UPSTREAM_ERROR")`; rate-limit text from the subscription → `GatewayError(429, "BUDGET_EXCEEDED")`. With `tools` in the request: parse the envelope, retry once with a corrective user message on `EnvelopeError`, then `GatewayError(502, "CLAUDE_BAD_ENVELOPE")`. Usage (input/output tokens) from `ResultMessage.usage` goes into `ModelResponse.usage`.
  - `usage_cap.UsageCap(redis, max_calls_per_5h: int, max_tokens_per_day: int)`: `async check() -> None` (raises `GatewayError(429,"BUDGET_EXCEEDED")`), `async record(tokens: int) -> None`. Calls: Redis sorted set `warden:claude:calls` of timestamps, window 5 h; tokens: key `warden:claude:tokens:<UTC date>` with 48 h TTL.
  - `hooks.WardenHooks(litellm.integrations.custom_logger.CustomLogger)`: `async_pre_call_hook(user_api_key_dict, cache, data, call_type)` enforcing, in order: (1) key alias `extractor` or `embedder` and `data.get("tools")` → 403 `TOOLS_NOT_ALLOWED`; (2) `metadata.max_conf ∈ {"confidential","restricted"}` and the target model is a `claude-max/` route → 403 `CONFIDENTIAL_TO_CLOUD`; missing `max_conf` on a Claude route → treated as `restricted` (fail closed); (3) Claude route → `UsageCap.check()`. `async_log_success_event` / `async_log_failure_event` → `UsageCap.record` (Claude only) and `llm_calls.insert(...)`.
  - `llm_calls.insert(pool, run_id: str | None, role: str, provider: Literal["ollama","claude-max"], model: str, input_tokens: int, output_tokens: int, latency_ms: int) -> None` (cost always 0).
  - Module-level instances referenced by `config.yaml`: `claude_max.claude_max_llm = ClaudeMaxLLM()` and `hooks.proxy_hooks = WardenHooks()` (the latter reads Redis/DB settings from env lazily on first call).
  - `GatewayError(Exception)` with `status`, `code`; the hook converts it to `fastapi.HTTPException(status, {"code": code, "message": ...})`.

- [ ] **Step 1: Write failing tests** — fake the SDK by monkeypatching `warden_gateway.claude_max.query` with an async generator yielding prepared message objects; fake Redis with `fakeredis` (`uv add --dev fakeredis`).
  - `test_envelope.py`: valid tool call parsed with generated `id`; fenced JSON accepted; `{"content":"hi"}` → content; non-JSON → `EnvelopeError`; unknown tool → `EnvelopeError`; args violating schema → `EnvelopeError`.
  - `test_claude_max.py`: plain text reply → `ModelResponse.choices[0].message.content == "hello"` and usage tokens copied; `ToolUseBlock` in stream → `CLAUDE_TOOL_USE_FORBIDDEN` and no content; token env unset → `CLAUDE_AUTH_MISSING` and `query` never called; bad envelope twice → `CLAUDE_BAD_ENVELOPE` with exactly 2 `query` calls; bad then good → tool_calls returned; options passed to `query` disable every tool (assert on the captured options object).
  - `test_usage_cap.py`: 50 calls within 5 h then 51st → `BUDGET_EXCEEDED`; call older than 5 h no longer counts; tokens over the daily cap → `BUDGET_EXCEEDED`.
  - `test_hooks.py`: extractor key + tools → 403 `TOOLS_NOT_ALLOWED`; planner key + `max_conf="confidential"` + `claude-max/...` model → 403 `CONFIDENTIAL_TO_CLOUD`; same with a local model → passes; missing `max_conf` on a Claude route → 403; cap exhausted → 429 `BUDGET_EXCEEDED`.
- [ ] **Step 2:** `uv run pytest services/gateway -q` → FAIL.
- [ ] **Step 3:** Implement (`uv add --package warden-gateway litellm claude-agent-sdk jsonschema redis asyncpg`).
- [ ] **Step 4:** Tests PASS, `make lint` clean.
- [ ] **Step 5: Commit** `feat(gateway): claude-max provider via agent sdk, usage cap, policy hooks`

### Task 9: Langfuse v3, gateway container, Go OpenTelemetry

**Files:**
- Create: `services/gateway/config.yaml`, `services/gateway/Dockerfile`, `scripts/bootstrap_gateway.py`, `firewall/internal/telemetry/otel.go`, `firewall/internal/telemetry/otel_test.go`
- Modify: `docker-compose.yml` (services `clickhouse`, `langfuse-redis`, `langfuse-worker`, `langfuse-web`, `gateway`), `.env.example`, `firewall/cmd/firewall/main.go`, `Makefile` (`up` runs `bootstrap-gateway` after health)

**Interfaces:**
- Langfuse: copy service definitions from Langfuse's official v3 `docker-compose.yml` at implementation time, adapted to: Postgres db `langfuse` on our `postgres`, our `minio` bucket `langfuse`, its own `langfuse-redis`, ClickHouse with a named volume. Headless init env (`LANGFUSE_INIT_ORG_ID=warden`, `LANGFUSE_INIT_PROJECT_ID=warden`, `LANGFUSE_INIT_PROJECT_PUBLIC_KEY`, `LANGFUSE_INIT_PROJECT_SECRET_KEY`, `LANGFUSE_INIT_USER_EMAIL=admin@acme.test`, `LANGFUSE_INIT_USER_PASSWORD`) so keys are known from `.env`. UI published on `127.0.0.1:3000`.
- Gateway `config.yaml`: `model_list` entries `planner` → `claude-max/claude-sonnet-5-5`, `judge` → `claude-max/claude-haiku-5-5`, `baseline` → `claude-max/claude-sonnet-5-5`, `planner-local`/`extractor` → `openai/llama3.1:latest` and `embedder` → `openai/nomic-embed-text` (all with `api_base: http://model-serving:8090/v1`, `api_key: os.environ/MODEL_SERVING_TOKEN`; real model choice happens in M0.5); `litellm_settings.custom_provider_map: [{provider: claude-max, custom_handler: warden_gateway.claude_max.claude_max_llm}]`; `litellm_settings.callbacks: [warden_gateway.hooks.proxy_hooks, langfuse]`; `general_settings.master_key`, `database_url` (`litellm` db).
- Dockerfile: base = pinned `ghcr.io/berriai/litellm` release tag; install Node 22 + `npm i -g @anthropic-ai/claude-code` (pinned version); copy and `uv pip install --system` the `warden-gateway` package; run as non-root with an empty `HOME/.claude` dir.
- `scripts/bootstrap_gateway.py` (uv script, idempotent): via `/key/generate`, create keys with `key_alias` ∈ `planner, planner-local, extractor, embedder, judge, baseline`, each restricted to its model names (`planner` also allows `planner-local` for fallback); writes the generated keys to `.env.local` (gitignored) as `LITELLM_KEY_<ROLE>`.
- Go: `telemetry.Setup(ctx, cfg config.Config) (shutdown func(context.Context) error, err error)` — OTLP/HTTP exporter to `${LANGFUSE_HOST}/api/public/otel` with header `Authorization: Basic base64(pk:sk)`; service name `warden-firewall`; W3C propagator. `telemetry.Middleware(next http.Handler) http.Handler` extracts `traceparent` and starts a server span per request. If keys are unset, Setup installs a no-op provider (firewall still starts).

- [ ] **Step 1: Write failing test** `otel_test.go::TestMiddlewareContinuesTrace` — with an in-memory span exporter (`tracetest.NewInMemoryExporter`), a request carrying `traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01` produces one span whose TraceID is `4bf92f3577b34da6a3ce929d0e0e4736`. `TestSetupNoKeysIsNoop` — Setup with empty keys returns nil error.
- [ ] **Step 2:** `go test ./internal/telemetry` → FAIL; implement; → PASS.
- [ ] **Step 3:** Add Langfuse + gateway to compose; `make up` → `docker compose ps` all healthy; `curl -sf localhost:3000/api/public/health` → `{"status":"OK"...}`.
- [ ] **Step 4:** One-time host step (document in README): `claude setup-token` → put the value into `.env` as `CLAUDE_CODE_OAUTH_TOKEN`. Then `make bootstrap-gateway`; `curl localhost:4000/v1/chat/completions -H "Authorization: Bearer $LITELLM_KEY_PLANNER" -d '{"model":"planner","messages":[{"role":"user","content":"Reply with the word ok"}],"metadata":{"max_conf":"internal"}}'` → content contains `ok`; an `llm_calls` row with `provider='claude-max'` exists.
- [ ] **Step 5: Commit** `feat(obs,gateway): langfuse v3, litellm gateway container, go otel export`

### Task 10: Smoke test, CI, ADRs, merge

**Files:**
- Create: `scripts/smoke.sh`, `.github/workflows/ci.yml`, `.golangci.yml`, `docs/adr/0001-litellm-gateway.md` … `docs/adr/0016-claude-max-subscription.md` (one file per ADR in spec §27 and design §13; format: Title, Status, Context, Decision, Consequences — 10–25 lines each, content taken from those sections), `docs/adr/README.md` (index)
- Modify: `README.md` (quickstart: prerequisites, `scripts/setup-colima.sh`, `cp .env.example .env`, `claude setup-token`, `make up`, `make smoke`, service URLs table)

**Interfaces:**
- `make smoke` (= `scripts/smoke.sh`) checks, printing `PASS`/`FAIL` per line and exiting non-zero on any failure:
  1. `make check-runtime` passes.
  2. `/readyz` 200 on api (8000), firewall (8080), model-serving (8090), gateway `/health/readiness` (4000), Langfuse `/api/public/health` (3000).
  3. `dbmate status` shows no pending migrations.
  4. `POST localhost:8000/v1/debug/trace` → returns `trace_id`; within 30 s, Langfuse `GET /api/public/traces/{trace_id}` (basic auth) lists observations from both `warden-api` and `warden-firewall`.
  5. Planner call through the gateway (Task 9 Step 4 command) returns content.
  6. Over-cap: set the Redis sorted set `warden:claude:calls` to `WARDEN_CLAUDE_MAX_CALLS_PER_5H` fresh entries, call the planner → HTTP 429 with `BUDGET_EXCEEDED`; then delete the key.
  7. Extractor key with `tools` → 403 `TOOLS_NOT_ALLOWED`.
- CI (`ci.yml`), triggers: push to `main`, `dev`, `feature/**`; PRs to `dev`/`main`. Jobs: `python` (astral-sh/setup-uv, `uv sync --all-packages --frozen`, ruff check, ruff format --check, mypy, `pytest -m "not integration"`), `go` (setup-go 1.25, `go vet`, golangci-lint action, `go test -race ./...`), `integration` (services: `pgvector/pgvector:pg16`, `redis:7`; run dbmate up, then `pytest -m integration`). No Claude or Ollama calls in CI (design ADR-009).

- [ ] **Step 1:** Write `smoke.sh`; run `make smoke` → all `PASS` (fix anything that fails at its root cause in the owning task's code).
- [ ] **Step 2:** Write CI + `.golangci.yml` (enable `errcheck, govet, staticcheck, gosec, revive, ineffassign, unused`); run `make lint test` locally → clean.
- [ ] **Step 3:** Write ADRs + README quickstart.
- [ ] **Step 4: Commit** `chore: smoke test, ci, adrs, readme quickstart`
- [ ] **Step 5: Merge**
```bash
git checkout dev && git merge --no-ff feature/m0-foundations -m "merge: M0 foundations"
make test
scripts/release.sh v0.0.0 "M0 foundations"   # merges dev into main, strips docs/, tags
```
- [ ] **Step 6:** Mark M0 `done` in `docs/superpowers/plans/2026-12-14-warden-roadmap.md`; commit on `dev` `docs: mark M0 done`.
