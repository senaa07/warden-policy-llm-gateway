# Redis Answer Cache and Run Queue Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Steps use checkbox syntax.

**Goal:** Repeated document questions are served from an encrypted, group-scoped cache, and web runs go through a fair, bounded Redis queue.

**Architecture:** Postgres is the truth. Triggers fill `cache_outbox`; a worker in the api turns rows into Redis generation bumps. Runs wait as `queued` rows with their order in Redis.

**Tech Stack:** FastAPI, asyncpg, redis-py asyncio, `cryptography`, dbmate, React, Docker Compose.

**Spec:** `docs/superpowers/specs/2026-12-19-redis-cache-and-queue-design.md` (binding; section numbers below refer to it)

## Global Constraints
- Never read or write `.env` or `.env.local`. Recreate containers only with `make up`. Never prune Docker.
- No Co-Authored-By or Claude lines in commits. No push, no merge.
- Python with uv, JS with npm. Find root causes; never suppress an error.
- Few tests: extend existing files; a new test file only where no existing file fits.
- No question, answer, argument or password in logs, traces, key names or API output.
- Every cache error is a miss. Every queue or claim doubt is "do not run".
- Do not approve tools or approvals. Do not run evals. Never call Claude from tests.
- :8000 and eval behaviour unchanged.

## Review Focus
- Change commits while a run is executing: its answer must not be saved (Task 1 and 3 tests).
- Same question, one user in an extra group: no sharing (Task 3).
- User disabled or demoted while waiting: judged at claim time (Task 2).
- Redis wiped while runs wait: they are pushed back and start once (Task 2).
- Leader ends without a cacheable answer: parked runs must not hang (Task 3).

### Task 1: Cache Redis, change queue, cache client (spec 3, 4)
**Files:** Create `db/migrations/20261222000001_cache_outbox.sql`, `services/api/src/warden_api/cache.py`. Modify `docker-compose.yml`, `env.example`, `services/api/pyproject.toml`, `uv.lock`, `services/api/src/warden_api/{main,serve}.py`, `web/app.py`, `web/app_state.py`, CI compose or env if needed. Test: `services/api/tests/test_cache_integration.py` (new).
**Produces:**
- `TOPICS: frozenset[str]` = org, documents, policy, tools, models, sessions
- `class Cache`: `async snapshot(topics: Iterable[str]) -> Snapshot | None`; `async get(key: str, topics: Iterable[str]) -> bytes | None`; `async put(key: str, value: bytes, snap: Snapshot, ttl_s: int) -> bool`; `async bump(*topics: str) -> None`; `async stats() -> dict[str, Any]`
- `class OutboxWorker`: `start()`, `async close()`, `async drain() -> int`
- `class Sealer(secret: str)`: `seal(purpose, data: bytes, aad: str) -> bytes`, `open(purpose, blob: bytes, aad: str) -> bytes | None`, `mac(purpose, data: bytes) -> str`
- [ ] Failing integration tests: put/get; each topic's table change makes get miss after drain; `last_seen_at` update writes no outbox row; change after snapshot makes `put` return False; heartbeat gone means miss; wrong password or Redis down means miss with no exception; tampered blob opens as None.
- [ ] Implement; migration up and down both run.
- [ ] `make lint`, `make test`, `make test-integration-py` pass. Commit.

### Task 2: Run queue (spec 6, except the parking paragraph)
**Files:** Create `db/migrations/20261222000002_run_queue.sql`, `services/api/src/warden_api/web/run_queue.py`. Modify `web/worker.py`, `web/runs_routes.py`, `web/views.py`, `runs.py`, `approval_watch.py`, `main.py`, `serve.py`. Tests: existing `services/api/tests/web/` run and restart files.
**Consumes:** `Sealer`.
**Produces:** `class RunQueue`: `async enqueue(user, run_id)` raising `QUEUE_FULL` / `QUEUE_UNAVAILABLE`; `async dequeue() -> str | None`; `async remove(user, run_id)`; `async position(run_id) -> int | None`; `async counts() -> dict[str, int]`; `async reconcile(pool) -> int`. Route `POST /api/v1/runs/{id}/cancel`.
- [ ] Failing tests: turn order across users; 101st refused with no open row; 12 parallel claims start once; Redis flushed then reconcile; restart keeps queued and fails running; disabled user fails at claim; cancel by owner only; `queued_query` NULL after claim and after cancel.
- [ ] Implement, run the suites, commit.

### Task 3: Saved answers and shared runs (spec 5, and parking in 6)
**Files:** Create `db/migrations/20261222000003_runs_cached_from.sql`, `services/api/src/warden_api/web/answer_cache.py`. Modify `graph.py`, `runs.py`, `web/worker.py`, `web/runs_routes.py`, `web/views.py`, `spans.py`. Tests: existing web run integration and warden run files.
**Consumes:** `Cache`, `Sealer`, `RunQueue`.
**Produces:** `class AnswerCache`: `async lookup(user_id, query, planner) -> Entry | None`; `async save(run_id, state, snap, answer) -> bool`; `async serve(...) -> bool`; lead functions `take_lead`, `release_lead`.
- [ ] Failing tests from spec 10 that concern answers, plus: literal part readable by the second user; a lead that ends uncached releases parked runs; `fresh` skips the lookup; `cached_from` is never in a response.
- [ ] Implement, run the suites, commit.

### Task 7: Rule-based groups (runs after Task 3, before Task 4)
**Spec:** `docs/superpowers/specs/2026-12-19-rule-based-groups-design.md` (binding)
**Files:** Create `db/migrations/20261222000004_group_rules.sql`. Modify the four files in `rag/corpus`, `rag/src/warden_rag/{frontmatter,ingest}.py`, `services/api/src/warden_api/web/admin_users.py`, `web/src/pages/admin/Users.tsx`, `web/src/api/types.ts`, `scripts/test_migrations.sh`. Tests: existing org, admin user and ingest files.
**Produces:** `group_rules`; the user view gains `automatic_groups: [{id, requires}]`.
- [ ] Failing tests: the before/after access matrix for all documents and people; joining both groups grants and leaving either removes; direct edits, chains and unknown groups are refused; an admin save keeps the automatic rows; ingest and the database refuse a person as a document reader.
- [ ] Implement, migrate up, down and up, run the suites, re-ingest check, commit.

### Task 8: Group limits on single documents and Slack channels (runs after Task 7, before Task 4)
**Spec:** `docs/superpowers/specs/2026-12-19-resource-groups-design.md` (binding)
**Files:** Modify `policies/bundles/ops-assistant.yaml`, `policies/rego/toolcall.rego`, `policies/tests/toolcall_test.rego`, the bundle compiler in `firewall/internal`, `firewall/internal/pipeline/codes.go`, the docs and slack skills if their text is wrong afterwards, and golden cases whose expected outcome changes.
- [ ] Failing Rego and integration tests for the spec's table, the fail-closed cases and the single message.
- [ ] Implement, run the suites and the golden case checker, `make up`, commit.

### Task 4: Sessions, groups, admin cache routes (spec 7, 8)
**Files:** Modify `web/{sessions,deps,auth_routes,admin_users,admin_platform,app}.py`, `rag_search.py` only if the group reader needs a wrapper. Tests: existing auth and admin files.
**Produces:** `GET /api/v1/admin/cache`, `POST /api/v1/admin/cache/clear`.
- [ ] Failing tests: second GET does no `user_sessions` update; logout, role change and disable refuse the next request at once; admin routes and all writes ignore the cached session; a non-admin gets 403 on both routes.
- [ ] Implement, run the suites, commit.

### Task 5: Frontend and docs (spec 8)
**Files:** Modify `web/src/pages/{Chat,MyRuns}.tsx`, `web/src/runs/{RunView,format}.*`, `web/src/api/types.ts`, `web/src/pages/admin/Platform.tsx`, existing vitest and `web/e2e/web.spec.ts`; `README.md` (app only), `progress-readme.md`, `docs/warden-overview.md`, `docs/adr/0032-redis-cache-and-run-queue.md`.
- [ ] UI states of spec 8, with loading, empty and error states; extend one vitest file and one e2e test.
- [ ] Docs. Correct the overview lines on Redis contents and per-call firewall latency.
- [ ] Web lint, typecheck, vitest, build. Commit.

### Task 6: Verification (controller)
- [ ] Opus security review of the whole branch, one fix wave, re-review.
- [ ] All suites, `make up`, live timing and sharing checks, then hand over to the user. No merge.
