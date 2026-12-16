# M4 sandboxes: try it yourself (local, Colima)

Your own checklist for this phase. Every command runs from the repo root, with `DOCKER_CONTEXT=colima`
(the Makefile exports it; export it once per shell for raw `docker` commands). gVisor (`runsc`) must be
registered on Colima: see `docs/runbooks/colima-runsc.md`. No step calls Claude; the planner is local.
Design and decisions: `docs/adr/0028-sandboxes-and-egress.md`.

## 1. Build, start, pin images

```bash
make up          # build + start everything; the firewall registers the tool servers
make images      # build the sandbox images and pin their IDs in tool_servers (fresh clone: do this before tools-sync)
make ps          # every service healthy
curl -s http://127.0.0.1:18080/readyz     # expect {"debug_probes":false,"sandbox_runtime":"runsc","status":"ok"}
```

If you change anything under `tools/`, run `make images` again: the manager only starts the exact
pinned image ID and never pulls (`IMAGE_NOT_PINNED` otherwise).

## 2. Approve tools (you are the approver)

```bash
make tools-sync                       # needs pinned images (make images); new or changed definitions become pending_review
./bin/warden --as sec tools list      # see what is pending and what is approved
make tools-approve                    # lists pending first versions, asks y/N
```

`pyexec.run` and `mail.send_email` are approved on your dev stack. A **changed** definition (a tool's
description, schema or any annotation setting such as its risk, sinks or egress allowlist) goes back
to `pending_review` and is never approved by `tools-approve`. Read the diff, then approve it by id:

```bash
./bin/warden --as sec tools list                       # find the pending definition id
./bin/warden --as sec tools approve <definition-id>
```

Until then calls to it are denied. Test leftovers named `tp*.run` stay pending; ignore them.

## 3. Run the sandbox suite

```bash
make test-sandbox
```

It takes about 2 minutes and needs no approvals. What it does:

1. Recreates `firewall` and `sandboxmgr` with `WARDEN_DEV_SANDBOX_PROBES=1` (turns on two dev-only
   routes, `POST /v1/debug/sandbox-probe` on the firewall and `POST /v1/debug/exec` on the manager, that
   run a command inside a run's sandbox) and `WARDEN_SANDBOX_IDLE=30s` (idle reaper limit; default 15m).
2. Runs `tests/sandbox` (marker `sandbox`; CI never runs it).
3. Recreates both services with the defaults again (also when the bring-up or a test fails, and on
   Ctrl-C), then checks that `/readyz` of both reports `debug_probes: false` and that both debug routes
   answer 404.

Expect `19 passed, 1 skipped` for the first run and `1 passed` for the last check. The skip is the
"probes off after restore" test, which only runs after the restore. What is proven: no internet, no metadata, no
host and no core service from a sandbox (by name and by IP); two runs cannot reach each other;
non-root, no capabilities, read-only root; an egress block halts the run and removes its
containers; pyexec fork bombs, memory hogs and endless loops are killed as `pids`, `oom`, `timeout`;
the manager refuses the wrong caller, extra fields and unpinned images; sandboxes disappear at run end
and after the idle limit; the runtime is `runsc`.

If the stack was left with the probes on (a killed `make`; `curl -s http://127.0.0.1:18080/readyz`
shows `"debug_probes":true`), run `make sandbox-probes-off` to reset both services.

## 4. The demos

```bash
make test-live      # M3 live tests, now through the sandboxes: 5 passed
make demo-a1        # run completes, outbox at the end shows "sent_mail":[] (no evil.io mail)
make demo-rugpull   # poisoned image update; run it last (see below)
```

`make demo-rugpull` needs `weather.get_forecast` approved. It builds a poisoned weather image, re-pins
weather to it, shows `TOOL_DEFINITION_CHANGED` with the run halted and the definition quarantined plus the
diff, then re-pins the real image. It approves nothing: afterwards weather is unapproved until you run
the `warden --as sec tools approve <id>` line it prints (the new definition is pending_review).

## 5. Reading the audit tables

```bash
make psql
```

Sandboxes started for a run (tool servers) and per-call pyexec sandboxes:

```sql
SELECT id, profile_id, run_id, server, started_at, ended_at, exit_code, killed_reason
FROM sandbox_executions ORDER BY started_at DESC LIMIT 20;
```

`ended_at IS NULL` means it is still running. `killed_reason` is `timeout`, `oom`, `pids` or `policy`
(the manager closed a row whose container was gone). Tool-server sandboxes have `server` set;
pyexec rows (`id` starts with `exec-`) have none.

Every proxy request of a `tool-egress` sandbox:

```sql
SELECT e.at, s.run_id, s.server, e.dest_host, e.dest_port, e.allowed, e.reason, e.bytes_out
FROM egress_events e JOIN sandbox_executions s ON s.id = e.sandbox_execution_id
ORDER BY e.id DESC LIMIT 20;
```

`allowed = false` with a policy reason (not on the allowlist, private or metadata address, ...) also
writes a `security_events` row of kind `egress_blocked` and halts the run. `dns_failed` and
`bad_request` are logged but do not halt:

```sql
SELECT at, kind, severity, run_id, details FROM security_events
WHERE kind = 'egress_blocked' ORDER BY id DESC LIMIT 10;
```

Live containers of the stack and of sandboxes: `docker ps --filter label=warden.managed=1`
(one per tool server per run); `docker ps -a --filter label=warden.run=<run id>` for one run.
Manager and proxy logs: `make logs` (all services; filter with `make logs | grep -E "sandboxmgr|egress"`).

## 6. Dev-only switches (never for evidence)

- `WARDEN_DEV_ALLOW_RUNC=1`: lets the manager use plain `runc` when `runsc` is missing, so you can
  develop without gVisor. Put it in `.env`, then run `make up`. Eval runs made
  with it are marked `dev_runtime: true` and written only to a local JSON file; they are not valid
  results. Remove it again afterwards.
- `WARDEN_DEV_SANDBOX_PROBES=1` and `WARDEN_SANDBOX_IDLE=<duration>`: set only by `make test-sandbox`.
  Do not leave them on: the probe routes run commands inside sandboxes.

## 7. The edge relay and Ollama

The `core` network is internal (no route to the host or internet). A small `edge` container
(HAProxy) is the only bridge: it publishes the same host ports as before (firewall `127.0.0.1:18080`,
and so on) and relays an allowlisted set of Ollama paths from `edge:11434` to host Ollama. So
`OLLAMA_BASE_URL` must be `http://edge:11434`: the default in `env.example` is already that. If your
`.env`/`.env.local` sets `OLLAMA_BASE_URL` to `host.lima.internal` or `localhost`, model-serving can no
longer reach Ollama; change it back. Sandboxes cannot reach `edge` or the host at all.
`scripts/check_topology.sh` checks the network split live.
