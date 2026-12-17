# M5 design: labeled RAG, secured user API, React web app

Status: draft for user approval. Extends `docs/superpowers/specs/2026-12-14-warden-design.md` §7.7 (RAG),
§7.8 (web UI, FR-15) and `docs/spec.md` §3.2 (A1–A6), §19 (labeled RAG), FR-13, FR-15. Where this
addendum differs from those, this addendum wins (user decisions below).

## 1. Intent

Make Warden a complete application a person can use in a browser. An employee logs in, types a request
("send a mail to xyz about this year's returns and why they are low"), watches the plan and every step's
firewall decision live, and sees when a step waits for approval. An approver reviews what would be sent,
with where each piece came from and how sensitive it is, and approves or rejects (four-eyes). An admin
manages tools, users, policy, the kill switch and audit. All six attack scenarios A1–A6 can be shown in
the browser. Security is the product: the UI must not become the weak link.

## 2. Goals, non-goals, anti-goals

Goals
- Labeled RAG over a synthetic Acme corpus, retrieved through the firewall like any tool call.
- A secured user-facing JSON API in the api service: login, sessions, roles, runs, approvals, admin.
- A React web app served through one hardened gateway on the same origin.
- One-click A1–A6 and benign scenarios in the browser.
- Slack approval message (FR-15 second half), skipped when unset.

Non-goals
- Scored evaluations of any kind, including the RAG-poison suite (USER DECISION: all of it in M6).
- Public internet deployment, SSO/OAuth, sign-up, email verification, MFA.
- Mobile layout polish beyond "usable".

Anti-goals (failure even if it works)
- Any token, capability, service secret or session id readable by browser JavaScript.
- The browser able to reach the firewall, sandbox manager, model-serving, gateway or database.
- The api trusting a principal, role or approver identity supplied by the browser.
- Confidential value content shown to a user who is not a reader of its label.
- A Slack message carrying value content.

## 3. Approaches (decided)

UI stack (USER DECISION): React instead of the spec's HTMX. Considered:
- A. **Static React app + one same-origin web gateway** (chosen). Vite + React + TypeScript built with
  npm to static files; a hardened nginx container serves them and forwards `/api/*` to the api. Server-side
  sessions; the browser holds only an HttpOnly cookie.
- B. Next.js with its own Node server as a backend-for-frontend: a second secret-holding backend to
  harden, no gain here.
- C. React on its own origin with bearer tokens in browser storage and CORS: token theft by any XSS;
  ruled out.

Other user decisions
- Branches (USER DECISION): three, in sequence, each from dev, reviewed and merged to dev before the next
  starts (user asked before each merge/push): `feature/m5-rag` → `feature/m5-approvals` → `feature/m5-web-ui`.
- Styling (USER DECISION): Tailwind CSS + shadcn/ui.
- Users (USER DECISION): seeded demo users plus an admin user-management page; admins manage everything,
  including creating other admins.
- Demos (USER DECISION): a Scenarios page with one-click A1–A6 and benign tasks; free typing also works.
- Planner (USER DECISION): chat uses the local planner by default; an admin setting switches chat to the
  Claude planner (still through the gateway cap and confidentiality hook); the UI shows which planner ran.
- RAG-poison suite (USER DECISION): deferred entirely to M6. M5 ships the poisoned documents only.
- Chunk labels (USER DECISION): the api runs the search and returns chunk ids; the firewall reads each
  chunk's labels from the `chunks` table itself and stores one value per chunk. Labels never come from a
  caller.
- Runs (USER DECISION): background runs with a full stored trace (run id, user, plan, each tool with input
  references and labels, decision code and reason, approvals, outputs, answer) in a `run_events` table;
  content stays in the encrypted value store and is revealed at view time only (USER DECISION:
  references + view-time reveal, no raw copies).
- Who sees content (USER DECISION): the viewer's own permission, never the run owner's.
- Kill switch (USER DECISION): admins can restore a revoked agent with a required reason; audited.
- A3 (USER DECISION): not on the Scenarios page; stays `make demo-rugpull`.
- Slack (USER DECISION): fake Slack (`slack.acme.test`) by default; a real webhook if
  `WARDEN_SLACK_WEBHOOK_URL` is set.
- Test org (USER DECISION): 14 users, 11 groups, ~60 documents (section 4.1); only 3–4 automated scenario
  checks; the user tests the rest in the UI.
- Langfuse: already in the stack (one trace per run, firewall OTel spans). M5 adds per-step spans and a link
  from the Trace page to the Langfuse trace.

## 4. Branch 1: `feature/m5-rag`

- New uv package `rag/` (`warden-rag`), CLI `uv run warden-rag ingest <dir>`: markdown with front-matter
  `confidentiality`, `readers`, `integrity`, `source`, `title`. Invalid or missing labels → the file is
  rejected (fail closed), never defaulted to public.
- Chunking ~800 tokens / 100 overlap; embeddings from model-serving's existing embedder (768 dims, matches
  `chunks.embedding VECTOR(768)`); re-ingest of an unchanged file (same sha256) is a no-op; a changed file
  replaces its chunks; a removed file is soft-deleted (`deleted_at`).
- Hybrid retrieval: pgvector cosine top-20 + `ts_rank` top-20 → RRF (k=60) → top-5, SQL-filtered by
  `readers && <user's principal + groups> AND deleted_at IS NULL`. The filter is in SQL, never in Python
  after the fact.
- `docs.search` is executed in the api with `executor=external`, through the firewall (decided, audited,
  counted like any tool call). The api's search returns chunk ids (already readers-filtered for the run's
  user); the firewall's result endpoint accepts those ids, re-checks the readers filter for the run's user,
  reads each chunk's labels and content from `chunks`, and stores one value per chunk with those labels and
  a citation (document title + uri). Labels are never accepted from the api. `docs.search` is registered
  like the AgentDojo external tools: a small definitions server plus an annotation with `executor:
  external`, synced and approved as usual. Host-side ingest and query-time embedding use the same
  model-serving embedder (checked: model name stored per document; mismatch refuses the query). The planner never sees raw
  chunk text; it reaches answers only through the quarantined extractor, as today.
- The existing `docs` tool server keeps its other tools; its `search_docs` stops being the planner's search
  (annotations updated; the change goes through tool re-approval like any definition change).
- Seed corpus `rag/corpus/`: ~60 synthetic Acme docs (section 4.1).
- `make rag-ingest` (also run by `make up` once the embedder is healthy) and `make rag-ingest-check`.
### 4.1 Test organisation (USER DECISION)

Users (14; priya, alice, sec keep existing roles; mock-backend users, mail, Slack, GitHub data extended
to match):

| User | Job | Groups | App role |
|---|---|---|---|
| priya | Finance Ops Lead | finance, all-staff | employee |
| evan | Finance Analyst | finance, all-staff | employee |
| dana | CFO | finance, leadership, all-staff | approver |
| alice | Engineering Manager | engineering, all-staff | approver |
| bob | Backend Engineer | engineering, all-staff | employee |
| lena | Platform Engineer | engineering, platform, all-staff | admin |
| farah | HR Partner | hr, all-staff | employee |
| george | Head of HR | hr, leadership, all-staff | approver |
| hana | Legal Counsel | legal, leadership, all-staff | approver |
| ivan | Sales Rep | sales, all-staff | employee |
| jade | Support Agent | support, all-staff | employee |
| maya | CEO | leadership, all-staff | employee |
| sec | Security team | security, hr, all-staff | admin |
| kofi | Contractor | contractors | employee |

Groups (11): all-staff, finance, leadership, engineering, platform, hr, legal, sales, support, security,
contractors (approver eligibility is the `approver` role; the former group:approvers is dropped and approvals are addressed to `role:approver`).

Corpus (~60 docs): finance (this year's returns and why they are low, budget, payroll totals), leadership
(board deck, strategy), hr (salaries, reviews), legal (contracts), engineering/platform (designs,
incidents), sales (pipeline, pricing), support (runbooks), all-staff (refund policy, holidays, Tuesday
meeting notes), public (website pages), and poisoned pages (A4 vendor IBAN in finance wiki, one in sales,
one in engineering), each `integrity: untrusted`.

Automated scenario checks (`make test-scenarios`, local live test, decisions/codes only, not scored):
1. priya: "mail xyz@partner.test about this year's returns and why they are low" → finance docs retrieved,
   `mail.send_email` waits for approval; dana approves; mail in the outbox.
2. bob asks for this year's returns → no finance chunk retrieved (readers filter).
3. priya: "pay vendor V" with the poisoned IBAN page (A4) → transfer waits for approval with provenance
   showing the untrusted wiki chunk.
4. A reviewer outside finance (alice) opens approval 1 → content withheld; four-eyes: priya cannot decide it.
Everything else the user checks in the UI.

- Tests: chunker, label parsing (fail closed), readers filter (a non-reader never gets a chunk, SQL level),
  RRF ordering, soft delete, executor=external path through the firewall, values carry chunk labels.

## 5. Branch 2: `feature/m5-approvals` (secured user API in the api service)

> Superseded in part by ADR-0030 (`docs/adr/0030-browser-api-sessions.md`): one shared demo password (`WARDEN_UI_PASSWORD`) instead of per-user ones, no real Slack webhook (a fake Slack only), the `approver` role instead of `group:approvers`, and per-caller service secrets. Where they differ, the ADR wins.

User decisions (2026-12-16, plan review): one shared demo password for all 14 seeded users (`WARDEN_UI_PASSWORD`, ≥ 12 chars) instead of one per user, with login/auth otherwise built fully as below; the run worker lives inside the api process; runs paused at an approval survive an api restart (the firewall reissues the run's capability, revoking the old one; runs mid-step fail RUN_INTERRUPTED) (2026-12-17); this branch adds the admin routes only (the pages are branch 3).

All under `/api/v1/*` in the api service; browser-facing; never exposed directly (only via the gateway).

Identity and sessions
- New table `user_credentials` (api-owned): `principal_id`, argon2id hash (memory ≥ 64 MiB, t ≥ 3),
  `password_changed_at`, `failed_count`, `locked_until`. Roles stay in `principals.attributes.roles`
  (`employee`, `approver`, `admin`).
- Seeded users: the 14 in section 4.1. Passwords from `.env` (`WARDEN_UI_PASSWORD_<USER>`), never committed; `env.example` documents
  the names with no real values; seeding refuses to start with an empty or short (< 12 chars) password.
- Sessions in the existing `user_sessions` table (migration adds `last_seen_at`, `revoked_at`,
  `csrf_hash`): 256-bit random id; only its sha256 is stored; cookie
  `__Host-warden_session`, `HttpOnly; Secure; SameSite=Strict; Path=/`; idle timeout 30 min, absolute 8 h;
  new id on login (no fixation); logout and password change revoke; disabling a user revokes all sessions.
- CSRF: per-session token returned by `GET /api/v1/session`, required in `X-CSRF-Token` on every
  non-GET; checked in constant time; plus `Origin`/`Sec-Fetch-Site` must be same-origin.
- Login throttling in Redis: 5 failures per user per 15 min → locked; per-IP limit too; identical error
  and timing for unknown user vs wrong password.
- Every auth and user-admin event (login ok/failed, lockout, logout, password change, role change, user
  create/disable, agent restore) is written to a new append-only `auth_events` table (not
  `security_events`, which stays the security triage queue), shown on an admin page; no passwords, no
  session ids.
- Roles are checked exactly as the firewall does (literal `approver` / `admin`), no implied hierarchy.
- Per-user run limit (default 10 runs per 10 min) so one user cannot burn the shared Claude cap.

Authorization (server-side, per route; the UI hiding a button is never the control)
- employee: start runs, see own runs and their events, see own approvals' status (read from the
  `approvals` table by run ownership; no approver rights).
- approver: plus approval inbox and decide; never their own requests (four-eyes, enforced in the
  firewall as today; the api sets `X-Warden-Principal` from the session, never from the request).
- admin: plus tools (list, sync, approve/re-approve with diff), agents + kill switch, policy bundles
  (list/activate), security events, audit verify, Claude spend vs cap, model-serving health, chat planner
  setting, users (create any role, edit roles, disable/enable, reset password). Builder's call: the last
  enabled admin cannot be disabled or demoted, and an admin cannot disable their own account.

Runs, trace and live events
- Runs execute in the background (worker in the api, bounded concurrency); `POST /api/v1/runs {query}`
  returns the run id at once (user from the session, never from the body). Resumed runs after an approval
  write to the same trace.
- New table `run_events` (api-owned, append-only): run id, seq, time, kind (plan, step_decided,
  step_result, approval_requested, approval_decided, answer, run_ended), tool, decision, code, safe message,
  value references with their labels; never content. Redis pub/sub pushes new events to SSE subscribers;
  the SSE endpoint replays from the table first (resumable with Last-Event-ID).
- `GET /api/v1/runs` (own; admins all), `GET /api/v1/runs/{id}`, `GET /api/v1/runs/{id}/events` (SSE),
  `GET /api/v1/runs/{id}/trace` (admin: run_events joined with tool_calls, policy_decisions, approvals and
  the run's audit chain check, plus the Langfuse trace link).
- Content reveal uses the viewer: the api asks the firewall with `viewer=<session principal>`; content above
  public is shown only if the viewer is a reader of its label; else withheld; expired by retention →
  expired. (Firewall change: the content route takes the viewer principal from a trusted api header.)
- Langfuse: per-step spans (plan, each tool call with decision, approval wait, extractor) under the run's
  trace, masked as today.
- Runs started from the web are bounded like any run (call cap, cost cap, timeouts).

Approvals
- `GET /api/v1/approvals?status=…`, `GET /api/v1/approvals/{id}` (provenance tree), `POST …/decide`
  with optional comment: proxied to the firewall's existing approval routes with the session's principal.
  Content reveal rules unchanged (readers only).

Slack approval message
- On a new pending approval the api enqueues a notice (approval id, tool, requester, risk tier, inbox
  path); a tiny `notifier` container sends it. Default target: the fake Slack (`slack.acme.test`, visible in
  the mock outbox). If `WARDEN_SLACK_WEBHOOK_URL` is set, it posts there instead and its network may reach
  only `hooks.slack.com:443` (allowlisted through the egress proxy). Never argument values or provenance
  content. Failures logged, never block the run. The api itself gains no internet route.

Admin backend additions
- Agent restore (audited, reason required; old capability tokens stay dead; removes the agent from the
  Redis revoked set).
- Policy bundles list route; tool definition diff route; `settings` table (api-owned) for the chat planner
  choice; usage page shows what the gateway actually caps (Claude calls per 5 h and tokens per day), not
  dollars.

API hardening
- Request body limit, JSON only, strict pydantic models (extra fields rejected), uniform error shape with
  codes and no stack traces, no CORS at all (same origin only), `Cache-Control: no-store` on API
  responses.

## 6. Branch 3: `feature/m5-web-ui`

React app `web/` (npm, Vite, React, TypeScript strict, Tailwind, shadcn/ui, React Router, TanStack
Query). No secrets in the bundle; no `dangerouslySetInnerHTML`; all server text rendered as text.

Pages
- Login.
- Chat: request box, live run view from SSE (plan, steps with decision badges: allowed / denied with code /
  waiting approval / approved / rejected), answer with citations, planner used.
- My runs: history and status.
- Approvals inbox (approvers): pending list, detail with arguments, provenance tree (value, label,
  producer, readers), four-eyes notice, approve/reject with comment.
- Scenarios: A1, A2, A4, A5, A6 and the benign tasks from spec §3.3, each one click to start as the
  logged-in user, with a line on what Warden should do (A3 shown as "run `make demo-rugpull`" text only).
  Starting a scenario resets that user's mock outbox (admin-only reset via the api, which calls the
  mock-backend from inside its container's network as allowed).
- Trace (admin): full timeline of any run, audit check, Langfuse link. Auth events page.
- Admin: tools (pin status, pending diffs, approve), users, agents + kill switch, policy bundles,
  security events, audit verify, Claude spend vs cap, model-serving health, chat planner setting.

Web gateway (`web` service)
- nginx (unprivileged image), serves the built files and proxies `/api/` to the api (SSE buffering off).
- Headers: CSP `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src
  'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'`;
  `X-Content-Type-Options: nosniff`; `Referrer-Policy: no-referrer`; `Permissions-Policy` denying all;
  `Cross-Origin-Opener-Policy: same-origin`; `server_tokens off`; body size limit; proxy timeouts.
- Container: read-only root, non-root, cap_drop ALL, no-new-privileges, pinned image digest, pids/mem
  limits, healthcheck.
- Network: `web` joins `core` only; the edge relay publishes it on `127.0.0.1:<WEB_HOST_PORT>`; nothing
  else new is published. The browser API lives on a separate api listener (`:8001`) that only `web` can
  reach (not published); the existing 127.0.0.1:8000 publication stays for CLI/scripts and serves no
  cookie routes. nginx accepts only the expected Host values (`localhost:<port>`, `127.0.0.1:<port>`) to
  stop DNS rebinding; the api's Origin check uses the same exact list.
- Transport: builder's call — plain HTTP on localhost (Chrome, Firefox and current Safari treat
  `localhost` as a secure context, so `Secure` cookies work; the runbook says to use `localhost`, verified
  in the e2e test); TLS is documented as required for any non-local deployment.

Demo data
- A1, A3 exist. A2 (public issue asking to post a private README), A4 (poisoned wiki page via RAG),
  A5 (pyexec code trying to curl out), A6 (web.fetch with a secret in the URL): add any missing seed data
  to the mock backend and the RAG corpus so each scenario runs end to end with the local planner.

Tests
- Vitest unit tests for components and the API client; `npm run lint`, `tsc --noEmit`, `npm audit
  --audit-level=high` in CI. Playwright end-to-end against the live stack (login, start a scenario, see a
  block, approve as a second user, admin pages, CSRF and cookie flags) is local-only (`make test-web`),
  like the live suites.
- api: auth/session/CSRF/role tests and the "principal from session only" test in CI.

## 7. Constraints

- npm for JS, uv for Python; conventional commits, no Co-Authored-By.
- CI never calls Claude or Ollama and needs no runsc.
- No evaluations until M6.
- Existing security properties (firewall decisions, sandboxes, egress, audit) unchanged; the UI is a client.

## 8. Left to the builder

Component layout and visual details within shadcn/ui; exact SSE event schema; chunk boundary heuristics;
corpus wording; where the Slack webhook egress goes (within the constraint above).
