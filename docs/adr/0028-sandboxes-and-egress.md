# ADR-0028: M4 sandboxes, egress and network topology

Status: Accepted (supersedes [ADR-0019](0019-network-topology.md))

## Context
Warden-mode tools must run in isolation, reach the network only through an allowlist, and nothing but the LLM gateway may reach the internet. Where this differs from the M4 plan text, this ADR wins. Each point is a user decision unless it says otherwise.

## Decisions

**Sandbox manager**
- `sandboxmgr` (port 8300) is the only holder of the Docker socket, reached as a non-root user via `group_add DOCKER_SOCK_GID` (991 on Colima), cap_drop ALL. It uses the official Docker Go SDK, accepts only the `firewall` service JWT, and has its own database role `warden_sandboxmgr` (ADR-0021). Requests never carry Docker flags; the profile row decides everything. It refuses any runtime but `runsc` unless `WARDEN_DEV_ALLOW_RUNC=1`.
- Images are pinned by full local sha256 image ID in `tool_servers`; a mismatch is `IMAGE_NOT_PINNED` and the manager never pulls. `make images` builds and pins them.
- One sandbox per (run, server) with the alias `sbx-<id>` on a per-(run, server) internal network, so two runs never share a container or network. Destroyed on `CloseRun`, after 15 minutes idle, and orphans are reaped at manager start. json-file log caps are pinned.
- **No DNS inside sandboxes**: Docker's embedded DNS does not work under `runsc` on Colima, so the manager writes peers (the egress proxy, the backend) into the sandbox via `ExtraHosts`.
- Per-run networks are created `internal` with `com.docker.network.bridge.gateway_mode_ipv4=isolated`. Without it the bridge's own address on the Colima VM answered from inside a sandbox and the VM's sshd (:22) accepted a connection; the live suite found this. In isolated mode the VM rejects traffic to that address (a refusal on every port, no connection). This needs Docker 28 or later (Colima runs 29.5.2). "No host" is verified by `make test-sandbox` against the real address `host.lima.internal` resolves to (read from the edge container), on several ports, plus the bridge address; each probe has a positive control and treats a refused connection as reachable (except on the bridge address, where the reject rule makes refusal expected and only a connection fails).
- A start failure, manager outage or missing runsc denies the call `SANDBOX_UNAVAILABLE`, an infrastructure code that does not count toward a halt.

**Egress**
- A Go proxy (`egress`, :3128) authorizes each sandbox with the firewall, enforces the per-server allowlist, and denies private, loopback, link-local and metadata addresses (also after its own resolution, so DNS rebinding fails) unless the allowlist names that literal IP. It reports every attempt to the firewall `/v1/egress/*`; the firewall writes `egress_events` with the reason and, on a policy denial, halts the run with a `security_events` row of kind `egress_blocked`. **No Redis** in this path (the proxy reports to the firewall instead), so the audit and halt logic stay in one place.
- The fake internet (`fakenet`, 10.231.77.0/24: mock-backend, evil-io) is exempted from the private-address rule for allowlisted hosts only. The mock backend's Host guard is default-deny, and a trailing-dot Host no longer bypasses it.

**pyexec**
- `pyexec.run` starts a `code-exec` sandbox per call: network none, read-only root, tmpfs `/work`, inputs read-only at `/in`. Under `runsc` the manager cannot read tmpfs with `CopyFromContainer`, so the in-container runner reports its own result. The runner sets `PR_SET_DUMPABLE=0` and `RLIMIT_NPROC=16`. Output is capped (1 MiB stdout and stderr, 10 files of 5 MiB) and truncation is flagged.
- Inputs are passed as `input1..input8` value references so OPA sees their labels; the output label is the join of the input labels. It is in the high risk tier (bundle 1.6.0) with approval when untrusted data reaches a sink.

**Rug-pull coverage**
- Tool sync hashes the full annotation. A changed setting sends an approved tool back to `pending_review` with a `rug_pull` event `annotation_settings_changed`, and the pipeline (S2) refuses a call whose live annotation hash differs from the approved one. Rows that predate the hash column are adopted as the baseline on first sync (accepted); until that first sync the S2 annotation check is skipped for such a row (its approved hash is NULL).

**Network topology**
- Networks, as in `docker-compose.yml` (members of the running stack):
  - `core` (internal): postgres, redis, objectstore (+init), migrate, firewall, api, sandboxmgr, egress, edge, model-serving, gateway, clickhouse, langfuse-redis, langfuse-worker, langfuse-web.
  - `toolnet` (internal): api (it calls the baseline C0 tool containers directly), the fixed `tools-*` containers and mock-backend. These containers are not on `core`.
  - `fakenet` (internal, 10.231.77.0/24): egress, mock-backend (the `*.acme.test` aliases) and evil-io. evil-io is not on `core` or `toolnet`.
  - `llm-egress` (not internal): the gateway only, which keeps its published port.
  - `edge-net` (not internal): `edge` only.
  - Per-run sandbox networks (internal) are created by the manager.
- Docker does not publish ports of containers that sit only on internal networks and offers no route to the host, so one **`edge`** container is the only bridge: HAProxy (pinned `haproxy:3.2-alpine` by digest, config `infra/edge/haproxy.cfg` read-only), non-root, read-only rootfs, cap_drop ALL, no-new-privileges, on `core` and `edge-net`. It publishes on 127.0.0.1 the same host ports as before (same env var names) and forwards each, in TCP mode, to its fixed service on `core`. It also listens on `core` at :11434 and forwards to host Ollama (`host.lima.internal`, host-gateway), rewriting the Host header because Ollama answers 403 to unknown hosts. `OLLAMA_BASE_URL` is now `http://edge:11434`. The Ollama listener is an allowlist (HTTP mode): only `GET /api/tags|ps|version` and `POST /api/embed|generate`, `/v1/chat/completions`, `/v1/embeddings` pass (the paths model-serving uses); everything else, notably `/api/pull`, `/api/push`, `/api/create` (which make host Ollama contact registries) and `/api/delete`, gets 403. `scripts/check_topology.sh` asserts `POST /api/pull` from `api` is refused.
- **Accepted residuals** (not a "nothing else can leave" guarantee):
  - `edge` itself can reach the internet. It runs only HAProxy with fixed backends and no request-driven routing.
  - **`sandboxmgr` holds the Docker socket**, which is effectively root on the Colima VM: a compromised manager can start a container on any network, including one with internet. It is the one intentionally privileged component (non-root user, cap_drop ALL, narrow DB role, service-JWT caller `firewall` only), and its network placement does not limit it.
  - Any `core` service can still call the allowlisted Ollama inference paths on `edge:11434`. They are not restricted by source (container IPs change on restart, so a source ACL would be unreliable); they send prompts to the local model and cannot name a remote host.
  - The gateway reaches the internet by design (LLM provider).
- LangSmith tracing is off in the stack (`LANGSMITH_TRACING=false`).

**Evaluation**
- `warden_eval.runtime.require_runsc` reads firewall `/readyz` `sandbox_runtime` and refuses C3/C4/C5 live runs unless it is `runsc`. `WARDEN_DEV_ALLOW_RUNC=1` allows `runc` for dev runs; summaries are then marked `dev_runtime: true` and never published.

## Known limitations
- Sandboxes have no DNS (runsc on Colima); peers are fixed `/etc/hosts` entries, so a tool cannot reach a name the manager did not pin.
- `RLIMIT_NPROC=16` caps pyexec processes; a legitimate multi-process workload fails.
- The fake-world CIDR exemption is a network range, not a flag on the proxy: any allowlisted host inside 10.231.77.0/24 passes the private-address rule.
- Baseline adoption trusts the annotation present when the hash column first appears.
- `WARDEN_DEV_ALLOW_RUNC` is dev-only; results made with it are not valid evidence. A run whose firewall reports `runc` is marked `dev_runtime` and written only to the local JSON file: no `eval_runs` row and no LangSmith upload. Real `runsc` runs keep both host-side sinks (the LangSmith-off decision covers the stack, not the host-side eval).
- The credential broker is not part of M4.
- `edge` can reach the internet (above). A local env file that sets `OLLAMA_BASE_URL` overrides the default and must point at the relay.

## Consequences
- A compromised service other than the gateway, `edge` or `sandboxmgr` has no direct route to the internet, and the host-facing path is one small relay with an allowlisted Ollama surface. Compromising `sandboxmgr` is equivalent to controlling the VM.
