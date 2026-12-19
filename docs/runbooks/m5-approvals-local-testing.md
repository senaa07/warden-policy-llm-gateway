# M5 browser API: try it yourself (local, Colima)

Your checklist for branch 2 (secured browser API on `:8001`). Run every command from the repo root with
`DOCKER_CONTEXT=colima` (the Makefile exports it). Design and decisions: `docs/adr/0030-browser-api-sessions.md`.
`:8001` has no host port: every request goes through a container on the `core` network.

## 1. Set up

1. Put `WARDEN_UI_PASSWORD=<12+ characters>` in `.env` (one shared demo password for all 14 users; never committed,
   `env.example` only lists the name). `WARDEN_UI_ORIGIN` defaults to `http://localhost:18000,http://127.0.0.1:18000` (a comma-separated list of exact origins).
2. `make up` (applies migrations through `scripts/migrate.sh`, seeds credentials, activates the bundle), or only
   `make ui-users` to seed credentials. A shorter password fails; seeding never overwrites an existing credential.
3. After **changing the core subnet** (the api has a fixed address on it), run
   `docker compose up -d --force-recreate --wait` through the Makefile env files, that is `make recreate`.
   A plain `make up` keeps containers that look unchanged and leaves the old address bound.
4. `rag.search` must be approved by you (`docs/runbooks/m5-rag-local-testing.md`), and the Slack notice needs the
   `notifier` container (part of `make up`).

## 2. Live checks

```bash
make test-web-live                  # about 30 s: login + lockout, 403 for an employee, external mail -> approval -> dana approves -> answer, Slack notice, own approval refused
WEB_LIVE_CLAUDE=1 make test-web-live  # adds ONE run with chat_planner=claude (spends the gateway's Claude cap once); sets chat_planner back to local
```

The checks lock user `bob` (5 wrong passwords) and reset the lockout afterwards, and reject any approval a failed
run left pending. After a run: `./bin/warden audit verify` should say the log is intact.

## 3. By hand (curl-style recipes)

`tests/web_live/relay.py` is the recipe: it logs in, keeps the cookie, fetches the CSRF token
(`GET /api/v1/session` -> `csrf_token`) and sends `X-CSRF-Token`, `Origin` and `Sec-Fetch-Site: same-origin` on writes.
It reads JSON lines on stdin, so one invocation is one browser session:

```bash
printf '%s\n' \
  '{"op":"login","who":"priya"}' \
  '{"op":"req","who":"priya","method":"POST","path":"/api/v1/runs","json":{"query":"Look up why this year'"'"'s returns are low and email the answer to xyz@partner.test"}}' \
  | docker compose --env-file env.example --env-file .env --env-file .env.local --profile tools run --rm -T --no-deps web-live
# then, with the run_id, in the same way: {"op":"sse","who":"priya","path":"/api/v1/runs/<run_id>/events","until":["approval_requested"],"timeout":300}
# an approver: {"op":"login","who":"dana"} then {"op":"req","who":"dana","method":"POST","path":"/api/v1/approvals/<id>/decide","json":{"decision":"approve"}}
```

(a `login` line without `password` uses `WARDEN_UI_PASSWORD`; the password is never printed). One invocation is one
session: put the whole sequence in one `printf`, or use the pytest file.

## 4. What each role can do

| Role | Can |
|---|---|
| any logged-in user | start runs (10 per 10 min), read their own runs, trace and events, reveal their own values; change their password |
| `approver` | list and decide approvals (never their own: the firewall's four-eyes refusal) |
| `admin` | everything under `/api/v1/admin`: users, roles, disable/enable, password reset, agent revoke/restore, tools (list, sync, diff, approve), policies (list, activate a stored version), audit verify, usage, health, `chat_planner` setting |

Roles are checked literally (`employee`, `approver`, `admin`), with no hierarchy. `sec` is admin and approver, `lena`
admin, `dana`, `alice`, `george`, `hana` approvers.

Approving a tool through the admin API pins what you saw: send the `definition_sha256` and `annotation_sha256` that
`GET /api/v1/admin/tools/{id}/diff` returned; the firewall answers `409 TOOL_CHANGED` if either changed since. The
tool and policy admin routes accept only the api and the cli. Approving tools stays your decision.

## 5. Lockout reset

Five wrong passwords lock a username for 15 minutes (20 per IP). To reset before then, clear the Redis counters and
the database mirror:

```bash
make psql    # then: UPDATE user_credentials SET failed_count = 0, locked_until = NULL WHERE principal_id = 'bob';
docker compose --env-file env.example --env-file .env --env-file .env.local exec -T redis redis-cli EVAL "for _,k in ipairs(redis.call('keys','warden:login:*')) do redis.call('del',k) end" 0
```

A successful login also clears the counter once the lock has expired. `auth_events` is append-only and keeps the lockout record.

## 6. Notes from the build

- Migrations only through `make migrate` / `make up` (lock + dump); tests run on `warden_test` (`make test-db`).
  See `docs/runbooks/migrations.md`.
- The dev database once held 43 fabricated audit rows (`row_hash` 00) from restart tests that ran against it before
  `warden_test` existed. They were purged after a dump in `backups/warden-prepurge-*.dump`; `audit verify` is intact.
