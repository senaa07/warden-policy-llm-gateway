# M5 Branch 2: Secured User API Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the browser-facing, session-authenticated `/api/v1/*` API that the React app (branch 3) will call: login, sessions, background runs with a stored trace and live events, approvals, Slack notice and the admin backend.

**Architecture:** A second FastAPI app (`warden_api.web`) runs in the api process on `:8001` (compose network only, never published; branch 3's nginx is its only client). It authenticates users with argon2id passwords and server-side sessions in an HttpOnly cookie, enforces roles per route, and talks to the firewall with a service token plus `X-Warden-Principal` taken from the session. Runs execute in an in-process bounded worker and append to `run_events`; Redis pub/sub feeds SSE.

**Tech Stack:** Python 3.12, FastAPI, asyncpg, redis-py, argon2-cffi, sse via `StreamingResponse`; Go firewall (net/http, pgx); Postgres 16; Redis.

**Spec:** `docs/superpowers/specs/2026-12-16-m5-approvals-rag-ui-design.md` §5 (and §3 decisions). Read §5 before every task.

## Global Constraints

- User decisions (2026-12-16): ONE shared demo password for all 14 seeded users from `.env` `WARDEN_UI_PASSWORD` (≥ 12 chars, never committed; `env.example` lists the name with no value); login/auth otherwise built fully per §5. Run worker lives inside the api process. Admin *pages* are branch 3; this branch adds routes only.
- argon2id: memory ≥ 64 MiB (`memory_cost=65536`), `time_cost ≥ 3`.
- Session id: 256-bit random (`secrets.token_bytes(32)`); only `sha256(id)` stored; cookie `__Host-warden_session`, `HttpOnly; Secure; SameSite=Strict; Path=/`; idle 30 min, absolute 8 h; new id on every login; logout and password change revoke; disabling a user revokes all their sessions.
- CSRF: per-session token from `GET /api/v1/session`; `X-CSRF-Token` required on every non-GET, compared with `hmac.compare_digest`; `Origin` must equal the configured site origin and `Sec-Fetch-Site`, when present, must be `same-origin`.
- Throttling (Redis): 5 failures per username per 15 min → locked 15 min; per-IP limit 20 failures per 15 min; unknown user and wrong password give the identical response (`401 LOGIN_FAILED`) and run the same argon2 verify (dummy hash) for equal timing.
- Roles checked literally (`employee`, `approver`, `admin`) from `principals.attributes.roles`, no hierarchy; a disabled principal can't log in or use a session.
- The api sets `X-Warden-Principal` only from the session, never from a request body, query or header.
- `run_events` and SSE carry references and labels only, never value content. Content is revealed only through the firewall with the viewer's permission.
- Per-user run limit default 10 runs per 10 min (`WARDEN_UI_RUN_LIMIT`, `WARDEN_UI_RUN_WINDOW_S`).
- API hardening: body ≤ 64 KiB, JSON only (`415` otherwise), pydantic models with `extra="forbid"`, error shape `{"code","message"}` with no stack traces, no CORS middleware, `Cache-Control: no-store` on every response.
- Every auth/user-admin event goes to append-only `auth_events` (no passwords, no session ids or hashes).
- Slack notice never contains argument values or provenance content; failures never block a run; the api gains no internet route.
- Conventional commits, NO Co-Authored-By trailer. Never read/write `.env`/`.env.local`. Never approve tools. CI never calls Claude/Ollama/runsc. `make lint`, `make test` green before every commit; `make test-integration` for DB/firewall tasks.

## Review Focus

1. A stolen cookie after logout, password change, user disable or role change → `401 SESSION_INVALID` on the next request (Task 2/3 tests).
2. An approver deciding an approval on their own run through the API → the firewall's four-eyes refusal surfaces unchanged; a body field naming another principal is rejected by `extra="forbid"` (Task 8 tests).
3. api restart while a web run is `running` → on startup it is ended `failed` with code `RUN_INTERRUPTED` and a `run_ended` event; SSE subscribers get the end event (Task 4 test).
4. A user requesting another user's run, events or SSE → `404 NOT_FOUND`, identical to a missing run (no existence leak); admins see all (Task 6 test).
5. SSE reconnect with `Last-Event-ID: n` → events `n+1…` exactly once, no gap between replay and live (Task 5 test).

---
### Task 1: Credentials, seeding and the browser app skeleton

**Files:**
- Create: `db/migrations/20261221000001_m5_auth.sql` (up/down): `user_credentials(principal_id TEXT PK REFERENCES principals(id), password_hash TEXT NOT NULL, password_changed_at TIMESTAMPTZ NOT NULL DEFAULT now(), failed_count INT NOT NULL DEFAULT 0, locked_until TIMESTAMPTZ)`; `ALTER TABLE user_sessions ADD last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(), ADD revoked_at TIMESTAMPTZ, ADD csrf_hash BYTEA` (`id` now holds the hex sha256 of the session id); `auth_events(id BIGSERIAL PK, at TIMESTAMPTZ NOT NULL DEFAULT now(), kind TEXT NOT NULL, principal_id TEXT, actor_id TEXT, ip TEXT, detail JSONB NOT NULL DEFAULT '{}')` with a trigger refusing UPDATE/DELETE (same pattern as the audit table).
- Create: `services/api/src/warden_api/web/__init__.py`, `web/app.py`, `web/passwords.py`, `web/seed.py`, `web/hardening.py`
- Modify: `services/api/pyproject.toml` (add `argon2-cffi`), `services/api/Dockerfile`/entrypoint (serve both apps), `docker-compose.yml` (api: `WARDEN_UI_PASSWORD`, `WARDEN_UI_ORIGIN`, required, no default: the browser app refuses to start without it; branch 3 sets the real value, tests set `https://testserver`), `env.example`, `Makefile` (`ui-users` target; `make up` runs it)
- Test: `services/api/tests/web/test_passwords.py`, `tests/web/test_hardening.py`, `tests/web/test_seed_integration.py`

**Interfaces:**
- Produces: `hash_password(pw: str) -> str`, `verify_password(hash: str, pw: str) -> bool`, `DUMMY_HASH: str` (passwords.py); `create_browser_app(get_pool, redis, firewall, settings) -> FastAPI` (app.py) with hardening middleware installed; `python -m warden_api.web.seed` seeds a credential for each of the 14 org users that has none (never overwrites); `MIN_PASSWORD_LEN = 12`.
- The api process serves the existing app on `:8000` and the browser app on `:8001` (two `uvicorn.Server`s in one event loop, `python -m warden_api.serve`). `:8001` is on `core` only and not in the edge relay.

- [ ] **Step 1: Failing tests**
  - `test_hash_params`: `argon2.extract_parameters(hash_password("x"*12))` has `type == Type.ID`, `memory_cost >= 65536`, `time_cost >= 3`; `verify_password(h, "x"*12)` is True, wrong password False, malformed hash False (no exception).
  - `test_hardening`: on a tiny route via `create_browser_app`: body of 65 537 bytes → `413 BODY_TOO_LARGE`; `Content-Type: text/plain` on POST → `415 JSON_REQUIRED`; extra field → `422 BAD_REQUEST` with `{"code","message"}` only; an unhandled exception → `500 INTERNAL` with no traceback text; every response has `Cache-Control: no-store`; an `OPTIONS` preflight with `Origin: https://evil.test` gets no `Access-Control-*` header.
  - `test_seed_integration` (marker `integration`): empty `WARDEN_UI_PASSWORD` → exit code 2 and message names the variable; 11 chars → exit 2; valid → 14 rows; second run → still 14 rows and hashes unchanged.
- [ ] **Step 2:** Run `uv run pytest services/api/tests/web -q` → FAIL (modules missing).
- [ ] **Step 3: Implement** the files above. `make ui-users` runs the seed one-shot in the api image on `core`; `make up` calls it and, if `WARDEN_UI_PASSWORD` is unset, prints `No WARDEN_UI_PASSWORD in .env: set it (12+ chars), then run make ui-users` and continues (exit 0); a too-short password fails `make up`.
- [ ] **Step 4:** `make lint && make test && make test-integration` → PASS; `scripts/test_migrations.sh` round-trips.
- [ ] **Step 5:** Commit `feat(api): user credentials, seeding and the browser api skeleton`.

### Task 2: Sessions, login, logout, CSRF and auth events

**Files:**
- Create: `web/sessions.py`, `web/auth_routes.py`, `web/deps.py`, `web/auth_events.py`
- Test: `tests/web/test_sessions_integration.py`

**Interfaces:**
- Consumes: Task 1 tables and `verify_password`, `DUMMY_HASH`.
- Produces: `SessionUser(principal_id: str, roles: frozenset[str], session_hash: str)` (frozen dataclass); dependency `current_user(request) -> SessionUser` (401 `SESSION_INVALID` when missing, unknown, revoked, idle > 30 min, older than 8 h, or principal disabled; updates `last_seen_at`); dependency `csrf_checked(user, request) -> SessionUser` for every non-GET; `require_role(role: str)` dependency factory (403 `ROLE_REQUIRED`); `record_auth_event(conn, kind, principal_id, actor_id, ip, detail)`; `revoke_sessions(conn, principal_id) -> int`.
- Routes: `POST /api/v1/login {username, password}` → 200 `{principal_id, roles}` + cookie; `POST /api/v1/logout`; `GET /api/v1/session` → `{principal_id, roles, csrf_token}`; `POST /api/v1/password {current_password, new_password}` (≥ 12 chars; revokes all sessions incl. the current one).
- Event kinds: `login_ok`, `login_failed`, `lockout`, `logout`, `password_changed`.

- [ ] **Step 1: Failing tests** (httpx `AsyncClient(base_url="https://testserver")`, `Origin` set to `WARDEN_UI_ORIGIN`):
  - `test_login_sets_host_cookie`: `Set-Cookie` starts with `__Host-warden_session=` and contains `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, no `Domain`; DB row id == sha256 hex of the cookie value, never the raw value.
  - `test_new_session_id_each_login`: two logins → different cookies; the first stays valid until logout.
  - `test_logout_revokes` / `test_password_change_revokes_all`: old cookie → 401 `SESSION_INVALID`.
  - `test_idle_and_absolute_timeout`: set `last_seen_at` 31 min back → 401; `created_at` 8 h 1 min back → 401.
  - `test_disabled_user_session_dies`: set `disabled_at` → next request 401.
  - `test_csrf_required`: POST without `X-CSRF-Token` → 403 `CSRF_FAILED`; wrong token → 403; `Origin: https://evil.test` with the right token → 403; `Sec-Fetch-Site: cross-site` → 403.
  - `test_unknown_and_wrong_identical`: unknown user and wrong password give byte-identical bodies and status 401 `LOGIN_FAILED`.
  - `test_auth_events_no_secrets`: after login/logout/password change, no `auth_events.detail` contains the password, cookie value or its hash.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3: Implement.** CSRF token: random 32 bytes per session, sha256 stored in `csrf_hash`, the raw token returned by `GET /session`.
- [ ] **Step 4:** `make lint && make test && make test-integration` → PASS.
- [ ] **Step 5:** Commit `feat(api): sessions, login and csrf for the browser api`.

### Task 3: Login throttling and lockout

**Files:**
- Create: `web/throttle.py`
- Modify: `web/auth_routes.py`
- Test: `tests/web/test_throttle_integration.py`

**Interfaces:**
- Produces: `Throttle(redis).check(username: str, ip: str) -> None` (raises 429 `LOGIN_LOCKED`), `.failed(username, ip)`, `.succeeded(username)`. Keys `warden:login:user:<username>`, `warden:login:ip:<ip>` with 15 min TTL. `user_credentials.failed_count/locked_until` mirror the per-user state for the admin view. Client IP = `request.client.host` (branch 3 sets uvicorn `--forwarded-allow-ips` to the web container only).

- [ ] **Step 1: Failing tests:** 5 wrong passwords → 6th attempt with the *right* password → 429 `LOGIN_LOCKED` and a `lockout` auth event; the same 5 failures on an *unknown* username → 429 too (no existence leak); 20 failures from one IP across different usernames → 429; after the TTL (fake clock or `redis.delete`) login works and counters reset on success.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** tests + lint PASS.
- [ ] **Step 5:** Commit `feat(api): login throttling and lockout`.

### Task 4: Background runs, run_events and the per-user limit

**Files:**
- Create: `db/migrations/20261221000002_run_events.sql`: `run_events(run_id TEXT REFERENCES runs(id), seq INT, at TIMESTAMPTZ NOT NULL DEFAULT now(), kind TEXT NOT NULL CHECK (kind IN ('plan','step_decided','step_result','approval_requested','approval_decided','answer','run_ended')), tool TEXT, decision TEXT, code TEXT, message TEXT, refs JSONB NOT NULL DEFAULT '[]', PRIMARY KEY (run_id, seq))`, append-only trigger; `ALTER TABLE runs ADD source TEXT NOT NULL DEFAULT 'service'` (`'web'` for browser runs).
- Create: `web/run_events.py`, `web/worker.py`, `web/runs_routes.py`
- Modify: `services/api/src/warden_api/runs.py` (extract the warden start/resume path into a function both routers call), `graph.py` (emit events through an optional `events` dep)
- Test: `tests/web/test_runs_integration.py`, `tests/test_graph.py` (event emission with the scripted LLM)

**Interfaces:**
- Produces: `RunEvents(pool, redis).emit(run_id: str, kind: str, *, tool=None, decision=None, code=None, message=None, refs: list[dict]=[]) -> int` (next seq under `SELECT … FOR UPDATE` on the run row or an advisory lock; publishes `{"seq":…}` JSON on Redis channel `warden:run:<run_id>` after commit). `refs` items are `{"value_id","label","integrity","confidentiality","readers"}` — never content. `message` is the firewall's safe message only.
- `RunWorker(concurrency: int = 4).submit(run_id, coro_factory)`; `start_web_run(user: SessionUser, query: str) -> str` returns the run id immediately.
- Route: `POST /api/v1/runs {query}` (≤ 2000 chars) → 202 `{run_id}`; planner from the `settings` row (Task 10; until then `local`). User from the session only.
- Per-user limit: Redis `warden:runs:<user>` sliding window → 429 `RUN_LIMIT`.
- Resumed runs (approval watcher) keep emitting into the same `run_id`.

- [ ] **Step 1: Failing tests:**
  - `test_post_returns_immediately`: with a graph stub that waits on an event, POST returns 202 with `run_id`, the `runs` row has `source='web'`, `user_id` = session user; a body field `user` → 422.
  - `test_events_sequence`: a scripted run that reaches an approval then completes after decision emits `plan`, `step_decided`, `approval_requested`, `approval_decided`, `step_result`, `answer`, `run_ended` with seq 1..n gapless.
  - `test_events_never_content`: the scripted tool output contains `SECRET-CANARY-7731`; no `run_events` column, ref, or Redis message contains it.
  - `test_run_limit`: 11th POST inside the window → 429 `RUN_LIMIT`; another user is unaffected.
  - `test_restart_marks_interrupted`: a `source='web'` run left `running` (not `waiting_approval`) at startup → `failed`, error code `RUN_INTERRUPTED`, a `run_ended` event appended.
  - `test_events_append_only`: UPDATE/DELETE on `run_events` raises.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** `make lint && make test && make test-integration` PASS.
- [ ] **Step 5:** Commit `feat(api): background web runs with a stored run_events trace`.

### Task 4b: Paused runs survive an api restart (user decision 2026-12-17)

The graph state is already checkpointed in Postgres; only the run's capability (api memory) and the approval watcher (api memory) are lost on restart. This task restores both.

**Files:**
- Modify (firewall): `firewall/internal/capability/lifecycle.go` — `Runs.Reissue(ctx, runID, agentID, userID string) (string, error)`; `firewall/internal/api/runs.go` — `POST /v1/runs/{run_id}/reissue {agent_id, user_id}` (caller `api` only) → `{capability}`. Tests in `capability` integration tests and `api` tests.
- Modify (api): `firewall_client.py` (`reissue_capability(run_id, agent_id, user_id) -> str`), `graph.py` (on a capability miss at resume, call `deps.reissue` instead of failing `RUN_NOT_RESUMABLE`), `main.py` startup sweep, `approval_watch.py` (re-arm from DB).
- Test: `tests/web/test_restart_resume_integration.py`, firewall integration tests.

**Interfaces / rules:**
- `Reissue` runs under the same locks as `Start` (run row `FOR UPDATE`, agent row `FOR SHARE`) and refuses unless: the run exists and matches agent and user (`RUN_MISMATCH`), it has started (`query_value_id` set, else `RUN_NOT_RUNNING`), `ended_at` is null (`RUN_ENDED`), status is `running` or `waiting_approval`, the agent isn't suspended (`AGENT_SUSPENDED`), and the agent's active bundle still has the run's pinned sha (`BUNDLE_CHANGED`). It revokes every earlier unrevoked token of the run (DB `revoked_at` + the Redis revoked-jti key, exactly like `End`/revoke), mints a new token with the same claims derivation as `Start`, stores it, and writes an audit record `capability_reissued` (run id, old jtis count, new jti) in the hash-chained audit log.
- api startup sweep, for warden-mode runs (web and service-token): `running` → failed `RUN_INTERRUPTED` (+ `run_ended` event for web runs), as today; `waiting_approval` → left open, and the watcher is re-armed for the run's pending approval (read from `approvals`). When the decision arrives, the resume path reissues the capability and continues the checkpointed graph, emitting into the same `run_events`. If reissue is refused, the run ends failed with the firewall's code (fail closed). An approval that expires is handled exactly as today.
- The sweep must finish before `:8001` accepts run starts (Task 4 fix).

- [ ] **Step 1: Failing tests:** firewall — reissue on a paused run returns a new token and the old token is refused at `POST /v1/toolcalls`; reissue on an ended run → 409 `RUN_ENDED`; suspended agent → 403; changed bundle → 409 `BUNDLE_CHANGED`; caller `cli` → 403; an audit record is written. api — a web run paused at an approval, api "restarted" (new app instance, empty `capabilities`, sweep runs), dana approves → the run completes with `answer` and `run_ended` in the same `run_events` sequence; a `running` run at restart → `RUN_INTERRUPTED`; reissue refused (agent revoked meanwhile) → run ends failed `AGENT_SUSPENDED`.
- [ ] **Step 2–4:** FAIL → implement → PASS (`make lint`, `make test`, `make test-integration`).
- [ ] **Step 5:** Commit `feat: paused runs survive an api restart (capability reissue)`.

### Task 5: Live events over SSE

**Files:**
- Create: `web/sse.py`
- Test: `tests/web/test_sse_integration.py`

**Interfaces:**
- Consumes: `RunEvents` channel `warden:run:<run_id>`, `run_events` table; the run-visibility check from Task 6 (`visible_run(pool, user, run_id) -> Record | None`; Task 6 owns it, implement it here first if Task 6 isn't done — it lives in `web/visibility.py`).
- Route: `GET /api/v1/runs/{id}/events` → `text/event-stream`; each event `id: <seq>\nevent: <kind>\ndata: <json>\n\n`. Subscribe to Redis first, then replay from the table where `seq > Last-Event-ID` (header or `?last_event_id=`), then stream live events dropping any `seq` already sent; close after `run_ended`; heartbeat comment every 15 s; max 50 concurrent streams per user (429 `TOO_MANY_STREAMS`).

- [ ] **Step 1: Failing tests:** replay of a finished run returns all events in order then closes; reconnect with `Last-Event-ID: 3` yields 4..n exactly once; an event emitted between replay and subscribe is neither lost nor duplicated (emit from a task while the replay query runs); another user's run → 404 `NOT_FOUND`.
- [ ] **Step 2–4:** FAIL → implement → PASS (lint, test, integration).
- [ ] **Step 5:** Commit `feat(api): live run events over sse`.

### Task 6: Run views, admin trace and viewer-based content reveal

**Files:**
- Create: `web/visibility.py` (if not created in Task 5), `web/trace.py`
- Modify (firewall): `firewall/internal/api/values.go` — new purpose `view`: caller must be `api`; the viewer is read from header `X-Warden-Viewer` (trusted because only the api service reaches it — same rule as `X-Warden-Principal`); no run ownership check; refuses with `READER_DENIED` unless the viewer is a reader of the value's effective label (public → anyone enabled); `EXPIRED` when retention removed the content. Firewall test in `values_test.go`/integration.
- Modify: `content.py` (`read(..., purpose="view", viewer=...)`)
- Test: `tests/web/test_run_views_integration.py`, firewall integration test

**Interfaces:**
- Produces: `visible_run(pool, user: SessionUser, run_id) -> Record | None` (own run, or any run for `admin`); routes `GET /api/v1/runs` (own; admin all; `?limit≤100&before=<started_at>`), `GET /api/v1/runs/{id}` (status, answer parts, approvals with status), `GET /api/v1/values/{value_id}` → `{state: "shown"|"withheld"|"expired", content?}` for a value referenced by a run the user can see, `GET /api/v1/runs/{id}/trace` (admin): `run_events` + `tool_calls` + `policy_decisions` + `approvals` + `audit_chain_ok` (from firewall `GET /admin/audit/verify` scoped to the run if supported, else the global result) + `langfuse_url` (`WARDEN_LANGFUSE_PUBLIC_URL` + the trace path; omitted when the run has no trace id).
- Employees see their own approvals' status from the `approvals` table by run ownership (no approver rights).

- [ ] **Step 1: Failing tests:** bob → priya's run → 404 identical to a missing id; sec (admin) → 200; priya views a finance value of her run → `shown`; bob asking for that value id → 404 (he can't see the run); lena (admin, not in finance) viewing it through the admin trace → `withheld` with no `content` key; expired → `expired`; firewall: `view` without `X-Warden-Viewer` → 400, caller `cli` → 403.
- [ ] **Step 2–4:** FAIL → implement → PASS (`make lint`, `make test`, `make test-integration`, `make opa-test` untouched).
- [ ] **Step 5:** Commit `feat: run views, admin trace and viewer-based content reveal`.

### Task 7: Langfuse per-step spans

**Files:**
- Modify: `graph.py`, `executor.py`, `extractor.py`, `approval_watch.py`
- Test: `tests/test_graph.py` (span names via an in-memory exporter or the Langfuse client mock already used in tests)

**Interfaces:** child spans under the run's `warden-run` trace: `plan`, `tool:<name>` (attributes `decision`, `code`, `risk_tier`; never args or content), `approval-wait` (approval id), `extract`. Masking as today.

- [ ] **Step 1:** Failing test: a scripted run produces spans `plan`, `tool:mail.send_email`, `approval-wait`, `extract` under one trace id; no span attribute contains the scripted canary string.
- [ ] **Step 2–4:** FAIL → implement → PASS. **Step 5:** Commit `feat(api): per-step langfuse spans`.

### Task 8: Approvals API and the Slack notice

**Files:**
- Create: `web/approvals_routes.py`, `services/notifier/` (tiny Python service: `pyproject.toml`, `Dockerfile`, `src/warden_notifier/main.py`), compose service `notifier`
- Modify: `web/worker.py` (enqueue on `approval_requested`), `docker-compose.yml`, egress allowlist config (add `hooks.slack.com:443` for the notifier only when `WARDEN_SLACK_WEBHOOK_URL` is set)
- Test: `tests/web/test_approvals_integration.py`, `services/notifier/tests/test_notifier.py`

**Interfaces:**
- Routes (approver role): `GET /api/v1/approvals?status=pending|approved|rejected|expired`, `GET /api/v1/approvals/{id}` (provenance tree as the firewall returns it), `POST /api/v1/approvals/{id}/decide {decision: "approve"|"reject", comment?: str ≤ 500}` — proxied to the firewall approval routes with a service token and `X-Warden-Principal` = session principal. Firewall codes (four-eyes, `APPROVER_REQUIRED`, already decided) pass through unchanged. Employees use `GET /api/v1/runs/{id}` for their own approvals' status (Task 6).
- Notice: api `RPUSH warden:notify` JSON `{approval_id, tool, requester, risk_tier, inbox_path: "/approvals/<id>"}` — exactly these keys. Notifier `BLPOP`s and posts to the fake Slack (the mock backend's Slack post endpoint, channel `#approvals`; find it in `tools/warden_tools/servers/slack.py` and the mock backend) or, if `WARDEN_SLACK_WEBHOOK_URL` is set, to that URL through the egress proxy. Networks: `core` (Redis) + the network that reaches the mock backend; no other route. Failures logged, never retried more than 3 times, never block.

- [ ] **Step 1: Failing tests:** dana lists pending → sees priya's approval; priya (no approver role) → 403 `ROLE_REQUIRED`; dana decides `approve` → run resumes and emits `approval_decided`; an approver deciding an approval on their *own* run → firewall's four-eyes code returned unchanged; body `{decision, principal: "dana"}` → 422; the enqueued notice has exactly the five keys and no argument value from the scripted call (canary check); notifier unit test: payload posted to the fake Slack URL; webhook mode posts to the configured URL; an HTTP 500 is logged and the loop continues.
- [ ] **Step 2–4:** FAIL → implement → PASS (lint, test, integration).
- [ ] **Step 5:** Commit `feat: approvals api and slack approval notice`.

### Task 9: Admin API — users, agents and security events

**Files:**
- Create: `web/admin_users.py`, `web/admin_ops.py`
- Modify (firewall): `firewall/internal/api/runs.go` — `POST /admin/agents/{id}/restore {reason}` (caller `cli`/`api`, admin principal; clears `suspended_at` and the Redis revoked-agent entry; old capability tokens stay revoked; audited in the hash-chained audit log; reason required, ≤ 500 chars); `bin/warden` gets `agents restore`.
- Test: `tests/web/test_admin_users_integration.py`, firewall integration test for restore

**Interfaces:** (all `require_role("admin")`, all mutations CSRF-checked and written to `auth_events`)
- `GET /api/v1/admin/users`; `POST /api/v1/admin/users {id, name, email, roles, groups, password}`; `PATCH /api/v1/admin/users/{id} {roles?, groups?, disabled?}`; `POST /api/v1/admin/users/{id}/password {password}`. Role/group/disable changes revoke that user's sessions and publish `warden:labels` (the firewall label-cache signal from branch 1). The last enabled admin can't be disabled or demoted (409 `LAST_ADMIN`); an admin can't disable themself (409 `SELF_DISABLE`). Event kinds: `user_created`, `role_changed`, `groups_changed`, `user_disabled`, `user_enabled`, `password_reset`, `agent_restored`.
- `GET /api/v1/admin/agents`; `POST /api/v1/admin/agents/{id}/revoke {reason}`; `POST /api/v1/admin/agents/{id}/restore {reason}` (proxied with the session principal).
- `GET /api/v1/admin/security-events?limit&before`, `GET /api/v1/admin/auth-events?limit&before`.

- [ ] **Step 1: Failing tests:** priya → any admin route 403; sec creates user `zoe` (employee) → zoe can log in; demote the last admin → 409 `LAST_ADMIN`; sec disables sec → 409 `SELF_DISABLE`; disabling bob kills his live session and a `warden:labels` message is published; revoke then restore the agent → a run can start again, an old capability token is still refused; restore without reason → 422.
- [ ] **Step 2–4:** FAIL → implement → PASS (lint, test, integration).
- [ ] **Step 5:** Commit `feat: admin api for users, agent restore and security events`.

### Task 10: Admin API — tools, policy, audit, usage, health, settings

**Files:**
- Create: `db/migrations/20261221000003_settings.sql`: `settings(key TEXT PK, value JSONB NOT NULL, updated_by TEXT REFERENCES principals(id), updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`, seeded `('chat_planner', '"local"')`.
- Create: `web/admin_platform.py`
- Modify (firewall): `tools.go` — `GET /admin/tools/{id}/diff` returning the definition diff against the last approved version, reusing whatever the CLI approve flow already computes (add the route only if none returns it). Modify (gateway): `GET /usage` (service token) → `{calls_5h, max_calls_5h, tokens_day, max_tokens_day}` from `usage_cap.py`.
- Test: `tests/web/test_admin_platform_integration.py`, gateway and firewall unit tests for the new routes

**Interfaces:** (admin only)
- `GET /api/v1/admin/tools`, `POST …/tools/sync`, `GET …/tools/{id}/diff`, `POST …/tools/{id}/approve` (proxied; the session admin is the approver).
- `GET /api/v1/admin/policies` (from `policy_bundles`: name, version, status, sha256 hex, activated_at), `POST …/policies/{name}/activate {version}`.
- `GET /api/v1/admin/audit/verify`, `GET /api/v1/admin/usage` (gateway caps: Claude calls per 5 h, tokens per day — no dollars), `GET /api/v1/admin/health` (model-serving, gateway, firewall `healthz`).
- `GET/PUT /api/v1/admin/settings/chat_planner {value: "local"|"claude"}`; Task 4's run start reads it.

- [ ] **Step 1: Failing tests:** employee → 403 on each; sync then diff shows the changed field; approve proxies with the session admin; activate an unknown version → firewall code passes through; usage returns the four integer fields; `PUT chat_planner "gpt"` → 422; set `claude` → the next web run records planner `claude` (graph stub).
- [ ] **Step 2–4:** FAIL → implement → PASS (lint, test, integration).
- [ ] **Step 5:** Commit `feat: admin api for tools, policy, audit, usage, health and planner setting`.

### Task 11: Live checks, runbook and ADR-0030

**Files:**
- Create: `tests/web_live/test_web_live.py` (marker `live`; excluded from CI like `tests/scenarios`), `docs/runbooks/m5-approvals-local-testing.md`, `docs/adr/0030-browser-api-sessions.md`
- Modify: `Makefile` (`test-web-live`), `README.md` (M5 row, short "browser API" section)

**Interfaces:** live checks run against the dev stack through a container on `core` calling `api:8001` (no host port): (1) login as priya with `WARDEN_UI_PASSWORD`, wrong password ×5 → locked; (2) priya → `/api/v1/admin/users` 403; (3) priya starts "email xyz@partner.test about this year's returns" → SSE shows `approval_requested` → dana logs in and approves → SSE shows `answer`, `run_ended`; the fake Slack outbox has the approval notice; (4) priya trying to decide her own approval → refused.

- [ ] **Step 1:** Write the live checks; run `make test-web-live` 3 times, record pass rate in the report.
- [ ] **Step 2:** Runbook: set `WARDEN_UI_PASSWORD`, `make ui-users`, curl recipes through a core container (login → cookie jar → csrf → run → events), what each role can do, lockout reset. ADR-0030: why server-side sessions + `__Host-` cookie + CSRF token + Origin check, shared demo password, in-process worker, `view` content purpose and `X-Warden-Viewer` trust rule, run_events references-only.
- [ ] **Step 3:** `make lint && make test` PASS; commit `test(m5): browser api live checks, runbook and ADR-0030`.
