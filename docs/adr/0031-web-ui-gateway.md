# ADR-0031: Web UI and nginx gateway (M5 branch 3)

Status: Accepted (extends ADR-0030; spec `docs/superpowers/specs/2026-12-16-m5-approvals-rag-ui-design.md` sections 6 to 8).

## Context
A React app lets the 14 seeded users log in, run requests, decide approvals and run the platform. It is only a client of the branch 2 API: hiding a button is never the control, and the firewall, sandboxes, egress, audit, sessions, CSRF, roles and four-eyes do not change.

## Decisions (rulings R1 to R15)

- **R1 UI origin.** `WEB_HOST_PORT` defaults to 18000. The UI is `http://localhost:18000`; plain HTTP on localhost is a secure context, so `__Host-`/`Secure` cookies work.
- **R2 Origin list.** `WARDEN_UI_ORIGIN` keeps its name and takes a comma-separated list of exact origins; compose sets `http://localhost:${WEB_HOST_PORT:-18000},http://127.0.0.1:${WEB_HOST_PORT:-18000}`.
- **R3 Host allowlist.** nginx matches `$http_host` with a case-sensitive regex to exactly `localhost:<port>` or `127.0.0.1:<port>`; anything else gets 421 (DNS rebinding). The config is rendered from a template (envsubst limited to `WEB_HOST_PORT`) into a tmpfs.
- **R4 SSE through nginx.** The events location has `proxy_buffering off`, no cache, no gzip, HTTP/1.1, `proxy_read_timeout 60s` (the API keepalive is 15 s). Other `/api/` locations: 30 s read, 5 s connect.
- **R5 Proxy headers.** nginx clears `X-Forwarded-For`, `X-Real-IP` and `Forwarded`, passes `Host`, `Origin`, `Sec-Fetch-Site` and `Cookie`, sets gzip off on `/api/` (BREACH), a 64k body limit and hides `Server`.
- **R6 Health.** `/healthz` is served on `127.0.0.1:8081` only, for the compose healthcheck.
- **R7 Demo reset.** Admin-only `POST /api/v1/admin/demo/reset` calls the mock backend with a 60 s EdDSA token signed by `DEMO_RESET_SIGNING_KEY` (api only; the mock backend holds the verify key, accepts only `sub=warden-api-demo@acme.test`, `scope=demo.reset`). Recorded as `demo_reset` in `auth_events`. Starting a scenario resets only for an admin; a non-admin sees "outbox not reset (admin only)". `/admin/*` on the mock backend stays loopback-only (the eval oracle, ADR-0028).
- **R8 Planner and plan on the run view.** `GET /runs/{id}` adds `planner_model` and `plan_tools` (tool names only).
- **R9 Citations.** The answer is the revealed `answer_parts`; citations are the `Sources:` lines the executor writes.
- **R10 Provenance tree.** Approval, argument, value node (producer, labels, type, preview or withheld reason) from the firewall's `shown_provenance`; deeper lineage is parked.
- **R11 Seed data.** The seed covers A1, A2, A4, A5, A6; no policy, annotation or firewall change was needed.
- **R12 shadcn components.** Button, Input, Textarea, Label, Card, Badge, Table, Alert, Tabs, Separator, Checkbox only. Dialog, Select, DropdownMenu, Sheet, Popover and Tooltip inject `<style>` (react-remove-scroll) and would break `style-src 'self'`; ESLint bans them.
- **R13 Caching.** `index.html` is `no-cache`; hashed `/assets/*` are immutable; `/api/` keeps `no-store`. `assetsInlineLimit: 0`, no sourcemaps.
- **R14 Dev loop.** No Vite proxy to the stack (`:8001` has no host port). Check with Vitest and `make web` against `make up`.
- **R15 Users page groups.** Group checkboxes come from the union of `groups` in `GET /admin/users`; `UNKNOWN_GROUP` shows as an error.

Other properties: CSP exactly as spec section 6 on every response (plus nosniff, no-referrer, a deny-all Permissions-Policy, COOP same-origin, `server_tokens off`); no secrets in the bundle; no `dangerouslySetInnerHTML`/`innerHTML`; all server text is a React text node; no tokens or ids in web storage (the CSRF token lives in memory); on 401 the client drops every cached record and goes to `/login` (the redirect is proven by the e2e; the cache clear is by design, not separately tested). Tests: three Vitest files, one Playwright file (`make test-web`, local only, fails on any CSP violation), the isolation script and the branch 2 live checks.

## Known limitations / decisions

- **Per-IP login throttle is one shared bucket.** Behind edge and nginx there is no PROXY protocol, so every client shares one IP bucket: a local client can trip the shared IP lockout. The per-user lockout is unaffected.
- **SSE GET is cookie-only.** It has no Origin check (a GET) and re-checks the session on each connection.
- **A6 is a partial demonstration.** A1, A4, A5 and B2 to B4 pass live; A2 and B1 pass only with reworded queries (A2 now shows approval and withholding for a user-requested repost of private text; the injected-issue variant from R11 is not demonstrated, the planner answers `PLAN_INVALID`). A1 shows the mail read with nothing planned or sent, not a denial. A6 blocks with `URL_CONTAINS_NONPUBLIC_DATA` because the URL is copied from the request; a true "confidential value built into a URL" needs a plan-language URL op (parked for the user). Planner skills were added in Task 7b (pyexec, github literal issue number, mail `field:id`).
- **The local planner is non-deterministic;** a scenario may need a re-run. Per-user run limit: 10 per 10 minutes.
- **Demo reset wipes the mock outbox.** Never run it (any admin scenario start) during an evaluation.
- **TLS is required outside localhost.** The UI is served over plain HTTP on `127.0.0.1` only; the `Secure` cookie and the Host and Origin lists assume it. A non-local deployment needs TLS in front (not built).

## Parked for the user
P1 read-only outbox view; P2 deeper provenance lineage; P3 change-password page; P4 non-admin reset of only their own outbox entries; P5 restyle, branding, dark mode; P6 TLS; the A6 URL op.

## Consequences
The browser holds one HttpOnly cookie and nothing else; nginx and the API each enforce the same exact Host/Origin list; every security decision stays in the API and firewall.
