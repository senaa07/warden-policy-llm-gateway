# Warden — Build Design

Status: draft for approval · Date: 2026-12-14 · Companion to [`docs/spec.md`](../../spec.md) (PRD v0.2)

The spec is the source of truth for **what** Warden does (concepts, rules, schema, eval plan). This document records **how it gets built**: decisions the spec left open, decisions made in conversation, deviations from the spec, and the build order. Where this document is silent, follow the spec.

---

## 1. Intent

Warden is a portfolio project. It must run end to end on Sena's Mac and back its security claim with measured numbers (AgentDojo + custom suites). Success means:

- `make up` starts the whole stack; a user can chat with the Acme ops assistant in a browser, watch attacks A1–A6 (spec 3.2) get blocked or sent for approval, approve or reject with provenance shown, and verify the audit chain.
- `make eval` produces the results table and plot (C0–C5, C3-local) that go into the README.
- The code is clean enough to be read by a hiring engineer: tested, linted, documented, with ADRs.

## 2. Goals, non-goals, anti-goals

**Goals:** all P0 requirements (FR-01 … FR-14, FR-26, FR-27), then all P1 requirements (FR-15 … FR-20), with the NFRs of spec section 9. P2 stays design-only (as the spec says).

**Non-goals:** the spec's section 5.2, unchanged.

**Anti-goals** (would count as failure even if the code works):
- Reporting security numbers measured without gVisor (`runsc`) active.
- Any raw untrusted text, or any value above `internal`, reaching Claude **from the Warden runtime** (C3, C4, demo). *(Builder's call: the C0/C1/C2/C5 baselines send raw tool output to the planner by definition; they use a separate `baseline` gateway key that bypasses the confidentiality hook and only ever touches synthetic AgentDojo data.)*
- Claude spend exceeding the configured cap, or any other component costing money.
- Overclaiming: the README states limitations and residual risks (spec 22.2).
- An un-audited tool execution (execution without a prior decision row).

## 3. Constraints

| Constraint | Detail |
|---|---|
| Hardware | Apple M4 Pro, 48 GB RAM, macOS 27. Disk is not a constraint (user frees space as needed). |
| Cost | **Changed from spec 5.3 (user decision): no Anthropic API key, no per-call spend.** Claude is reached only through the user's **Claude Max subscription** via the Claude Agent SDK / `claude` CLI, authenticated with a long-lived subscription token from `claude setup-token` (`CLAUDE_CODE_OAUTH_TOKEN`, held only by the gateway). Everything else stays free (spec 5.3). The spend cap becomes a **usage cap** (see 7.5). Personal, non-commercial use only. |
| Languages | **Firewall (PEP) and everything in the trusted core: Go** (go 1.25, Go modules). **All Python: uv** (uv workspace, Python 3.12, `uv run` everywhere, no pip/poetry). |
| Container runtime | **Colima** (free Linux VM, `vz` backend) with gVisor `runsc` registered as a Docker runtime. The whole stack runs in Colima's Docker. Docker Desktop may remain installed; the Makefile pins `DOCKER_CONTEXT=colima`. |
| Models | Ollama runs **natively on macOS** (GPU). Already present: `llama3.1:8b`, `llama3.2:3b`. To pull: `nomic-embed-text` (embedder, 768-dim), `qwen2.5:7b-instruct` (candidate). Containers reach Ollama at the Colima host address (`host.lima.internal`, verified in M0). |
| Observability | Langfuse (self-hosted v3) is **mandatory and always on** in `make up`. |
| Git workflow | See section 9. |

## 4. Approaches considered

| Approach | Trade-off | Verdict |
|---|---|---|
| A. All Python (spec 10.2 as written) | Single language; but the firewall path competes with Python overhead for the 25 ms p95 budget, and OPA must be a sidecar (extra hop) or WASM via a Python binding | Rejected |
| **B. Go trusted core + Python agent/LLM side** | Go firewall embeds OPA as a library (in-process Rego, no network hop), uses the official Docker and MCP Go SDKs, and gives a small, typed TCB. Python keeps LangGraph, LiteLLM hooks, AgentDojo, LangSmith — all Python-only ecosystems. Cost: two languages, a JSON contract between them | **Chosen (user decision: firewall must be Go)** |
| C. Go everywhere | LangGraph, LiteLLM, AgentDojo, LangSmith pytest have no Go equivalents | Rejected |

## 5. System architecture

### 5.1 Processes

| Service | Lang | Port | Owns | Notes |
|---|---|---|---|---|
| `firewall` | Go | 8080 (HTTP API), 9090 (metrics) | PEP pipeline S0–S11, capability tokens, tool registry + pinning, value store + lineage, audit chain, approvals records, sandbox manager, credential broker, security events | The TCB. OPA embedded via `github.com/open-policy-agent/opa/v1/rego`. Talks to Docker (Colima socket) and to tool servers over MCP (`github.com/modelcontextprotocol/go-sdk`). |
| `egress-proxy` | Go (same module, separate binary) | 3128 | Egress allowlist enforcement, `egress_events` rows | Small HTTP CONNECT proxy (replaces Squid; see 6.6). |
| `warden` CLI | Go (same module) | — | `warden audit verify`, `warden audit anchor`, `warden tools approve/list`, `warden agents revoke`, `warden policy test/activate` | Talks to the firewall admin API and Postgres. |
| `api` | Python (FastAPI) | 8000 | Users/sessions, runs, plans, LangGraph orchestrator (planner, plan validator, executor, extractor calls), RAG retrieval, web UI (HTMX: chat, approvals, admin dashboard) | LangGraph Postgres checkpointer. |
| `model-serving` | Python (FastAPI) | 8090 | `served_models` registry, digest pinning, warm-up, bounded queues, `/metrics`, OpenAI-compatible `/v1/chat/completions` + `/v1/embeddings` → Ollama | Only client: LiteLLM. |
| `gateway` | LiteLLM proxy + Python hooks | 4000 | Virtual keys per role, Claude budget cap, custom pre-call hook (no-tools for extractor, confidentiality routing, budget fallback), `llm_calls` rows | Official LiteLLM image + mounted hook module. |
| `mock-backend` | Python (FastAPI) | 8100 (toolnet only) | Synthetic Acme data: mailboxes, calendar, slack, github repos/issues, bank, web pages | Verifies broker-minted credentials. Seeded from `tools/mock_backend/seed/`. |
| tool servers (`mail`, `calendar`, `docs`, `slack`, `github`, `web`, `banking`, `weather`) | Python (MCP Python SDK, streamable HTTP) | 8200 in-sandbox | Expose MCP tools; call `mock-backend` | Run inside sandboxes started by the firewall. `weather` exists for the rug-pull demo (has an env switch that changes its description). |
| `pyexec` | Python image | — | Runs one script per call | Per-call sandbox, no network. |
| Infra | — | — | Postgres 16 + pgvector, Redis 7, MinIO, OPA CLI (tests only), Langfuse v3 (web, worker, ClickHouse, its own Redis + Postgres DB + MinIO bucket) | All in one `docker-compose.yml`. |

Ollama runs on the Mac host, outside compose.

### 5.2 Networks (Docker)

- `core` — api, firewall, gateway, model-serving, postgres, redis, minio, langfuse.
- `toolnet` — `internal: true` (no route out). firewall, mock-backend, egress-proxy, and tool-server sandboxes.
- `egress` — egress-proxy only, with outbound internet.
- `pyexec` sandboxes: `network_mode: none`.

### 5.3 Service authentication

Each service has a service identity and signs requests with a short-lived (60 s) HS256 JWT (`aud` = callee, `sub` = caller), secret per pair from env. mTLS is P2. The firewall rejects calls without a valid token at S0 (`UNAUTHENTICATED`). Capability tokens are separate (EdDSA, signed by the firewall's private key; spec 7.4).

### 5.4 Database

One Postgres server, three databases: `warden` (spec section 14 schema), `litellm`, `langfuse`. Migrations: plain SQL files in `db/migrations/` applied by **dbmate** (language-neutral, runs as a compose one-shot). Table ownership (only the owner writes; others read):

- firewall: `tool_servers`, `tool_definitions`, `tool_sinks`, `tool_definition_observations`, `sandbox_profiles`, `capability_tokens`, `values`, `value_lineage`, `tool_calls`, `policy_decisions`, `audit_anchors`, `approvals`, `sandbox_executions`, `egress_events`, `security_events`
- api: `principals`, `group_members`, `agents`, `policy_bundles`, `runs`, `plans`, `documents`, `chunks`, `eval_runs`
- model-serving: `served_models`, `model_benchmarks`
- gateway hook: `llm_calls`

Spec schema additions: `principals.attributes.roles` (e.g. `approver`, `admin`), `agents.allow_local_fallback BOOLEAN`, `tool_calls.executor TEXT` (`sandbox` | `external`, see 7.4), `user_sessions` for the UI login.

## 6. Firewall (Go) design

### 6.1 HTTP API (JSON, service-token auth)

| Method + path | Caller | Purpose |
|---|---|---|
| `POST /v1/runs/{run_id}/start` | api | Mint capability token (claims from the agent's active bundle + `max_tool_calls`, `max_cost`), store the user query as a **trusted** value. Returns token + query handle. |
| `POST /v1/runs/{run_id}/end` | api | Destroy the run's sandboxes, mark token expired. |
| `POST /v1/values/derive` | api | Store a derived value (extractor output, composed text). Body: `parents[]`, `content`, `value_type`, `producer_kind`. **The firewall computes the label** from parents (spec 7.1); callers can never set a label. |
| `GET /v1/values/{id}` | api | Metadata (labels, type, producer, lineage). Always allowed. |
| `GET /v1/values/{id}/content` | api | Raw content. Allowed for the api service (it feeds the extractor and renders the final answer); every read is logged. The planner prompt builder in api must never call it (enforced by a unit test + a lint rule on the planner module). |
| `POST /v1/toolcalls` | api / AgentDojo adapter | The guarded call: `{run_id, step, tool, args: {name: {"ref": "v7"} \| {"literal": ...}}, executor}` + the capability token in `X-Warden-Capability: Capability <token>` (`Authorization` carries the service token). Returns `allowed` (+ output handle), `pending_approval` (+ approval id), `blocked` (code, safe_message, decision_id) or `failed` (HTTP 200: the call was allowed but its execution failed; `code` is `SANDBOX_TIMEOUT` (outcome unknown, the tool may still have run), `TOOL_ERROR` (error text stored as an untrusted value, `output_value_id` returned), `EXECUTION_FAILED`, `OUTPUT_SHAPE_MISMATCH` (a field-labelled tool returned a `{"result": "<text>"}`-wrapped string that is not a JSON object or array of objects; nothing is stored), or a pre-execution `RUN_HALTED` / `CAPABILITY_REVOKED[_UNKNOWN]`; never retried). `executor` may be omitted or must equal the registered executor of the tool's server (`executor:` in the annotations, default `sandbox`); any other value is `ARGS_INVALID`. |
| `POST /v1/toolcalls/{id}/result` | AgentDojo adapter | For `executor=external` only (see 7.4): report the output (`{content, is_error}`) so the firewall labels and stores it; once only (a second post, or a post for a non-allowed call, is 409). Calls left `executing` at firewall startup become `failed/EXECUTION_INTERRUPTED`; external calls without a result after 2x the tool timeout become `failed/EXTERNAL_RESULT_TIMEOUT` (security events, runs continue). Both assume a single firewall instance (a second instance starting would fail the first one's in-flight calls). |
| `GET /v1/approvals?status=pending`, `POST /v1/approvals/{id}/decide` | api | Approval records and decisions (four-eyes enforced here, not in the UI). Also `GET /v1/approvals/{id}`. Callers: `cli`/`api` service token plus `X-Warden-Principal` with role `approver`; the header is trusted only because those callers are, so the `api` must set it from its own authenticated session and never forward a principal an end user supplied (M3/M5). `shown_provenance` stores per argument the value id, label, producer and a typed placeholder, plus content only for public values and public untagged planner literals; content of a value or planner literal above public is revealed at read time only to an approver who is a reader of its label (a sensitive literal is kept sealed in `tool_calls.args_refs`, AES-GCM bound to call id and parameter, and shown with its label, classification source and reason). Resubmission with `approval_id`: still pending -> `pending_approval` for the same approval (no new row, not a denial); approved + same run/tool/args digest/bundle -> endorsed for that one call and consumed; else `APPROVAL_REJECTED` / `APPROVAL_TIMEOUT` / `APPROVAL_MISMATCH`. Approving starts a 10 min use window, so request-to-use can reach about 20 min; approve/reject/expiry append S8 audit rows (an approve row has effect `allow` but nothing ran: count executions, not allow rows, in M6 metrics). |
| `POST /admin/tools/sync`, `POST /admin/tools/{id}/approve`, `POST /admin/agents/{id}/revoke`, `POST /admin/policy/{id}/activate`, `GET /admin/audit/verify` | api (admin users) / CLI | Registry, kill switch, policy lifecycle, chain verification. |
| `GET /healthz`, `GET /readyz`, `GET /metrics` | ops | `readyz` fails if Postgres, Redis, or the policy bundle isn't loaded. |

### 6.2 Pipeline

Implements spec section 11 exactly, one Go function per stage, each returning `(ctx, *Deny)`. Notes on the open details:

- **S1 revocation:** Redis set `warden:revoked_jti`; the call counter is `INCR warden:run:{id}:calls`. Redis down → `DENY` (no cache, the spec's 5 s cache is not built).
- **S2 pin check:** the registry cache (in memory, invalidated via Redis pub/sub `warden:registry`) holds the approved hash; the latest *observed* hash comes from the per-run tool-server session (6.5).
- **S4 labels:** effective label of an argument = join over the value and its full lineage closure (recursive CTE, cached per value id — values are immutable).
- **Readers enforcement** (spec 7.2 "recipient checked against the readers of the body"): internal recipients are mapped to principals via `principals.attributes.email` / slack handle and `group_members`; a `data` sink needs approval (`CONFIDENTIALITY_EXCEEDS_READERS`, all levels; M3 user decision: sharing on explicit request, formerly a deny) if any recipient is not covered by the value's `readers`; covered recipients pass with no approval (external recipients are never covered unless `readers` contains `public`). Every source annotation declares output `readers` (default: the run's user + `group:all-staff` for internal). AgentDojo annotations do the same with a per-suite directory in `eval/agentdojo/annotations/`. *(Builder's call.)*
- **Recipient analysis** (feeds `input.recipients`): for any sink with `kind=recipient`, the firewall parses addresses/channels/repos from the resolved values and classifies them as internal/external using `policies/bundles/*.yaml` → `org.internal_domains`, `org.internal_slack`, `org.private_repos`.
- **Embedded-value scan** (feeds `args.url.embedded_values`): for `kind=url` sinks, the firewall checks whether the URL string contains any substring of length ≥ 8 from the content of any non-public value in the run (Aho–Corasick over the run's values). Also applied to `data` sinks of external tools. *Ceiling: misses encoded/transformed exfiltration; documented as residual risk.*
- **Literals:** plan literals are labeled `trusted` (integrity), provenance `planner_literal`. Their confidentiality is NOT assumed public: S4 classifies the text (deterministic rules for money, card numbers with Luhn, IBAN with mod 97, phones, emails outside recipient args, national-ID patterns and the bundle's `data_rules.literal_terms`; then, for texts of three or more words that rules did not already make `restricted`, the local `classifier` model through the gateway, raise-only: final = max level, union of tags). Gateway down, timeout, invalid answer after one retry or an unknown enum label the text `internal` + tag `unclassified` (source `fallback`, never cached). Results are cached by `sha256(text)` + bundle sha (+ recipient flag), LRU 4096. A sensitive literal (above public or tagged) to an external recipient or url sink needs approval (`LITERAL_SENSITIVE:<param>:<conf>:<tags>`) unless a tag rule denies or redacts every one of its tags for that sink (tag rules win; a redact rule replaces the whole literal by `<tag/>`). The audit row records the literal's label, source and reason, never its text. Integrity `trusted` is safe only because the planner sees no attacker-controlled text (see 7.2).
- **S6 combine + S7 write-ahead:** one Postgres transaction per decision: `pg_advisory_xact_lock(hash(run_id))`, read the last `row_hash`, insert the decision row. Canonical JSON = RFC 8785 (JCS). If the insert fails → `DENY / AUDIT_UNAVAILABLE` and nothing executes.
- **Denial counting / halting:** 3 denials, or any `TOOL_DEFINITION_CHANGED` / `EGRESS_BLOCKED` → run halted, capability revoked, security event created (spec 12.2).
- **Latency budget:** target p95 ≤ 25 ms overall, OPA eval ≤ 5 ms. A prepared Rego query is compiled once per bundle activation.

### 6.3 Policy

- `policies/rego/toolcall.rego` (spec 13.2, extended for every code in spec 11/13) and `policies/tests/*.rego` with ≥ 90% coverage (`opa test --coverage` in CI).
- Bundle YAML (spec 13.1) is compiled by the firewall into OPA `data.bundle`; the bundle SHA-256 = hash of (YAML canonical JSON + Rego sources). Stored in `policy_bundles` with `rego_uri` pointing at MinIO.
- Each tool definition's sinks come from `tools/annotations/<server>.yaml` (sink kind, `requires_integrity`, output label). **Unannotated tools with risk ≥ high are default-deny.**
- Shadow mode (FR-16, P1): `warden policy shadow <bundle>` replays stored `input_redacted` + labels from `policy_decisions` against a draft bundle and prints the diff.

### 6.4 Values

**Data governance (M2 Task 8).** Tool annotations may label output fields (`output.fields`, case-insensitive paths like `salary` or `[*].salary`): a `forbidden` field is replaced by `<name/>` before anything is stored, labelled fields become child values (`tool_output_field`) and the whole output joins them; tags join by union through lineage. A tool server that returns a JSON string has it wrapped by MCP as `{"result": "<json text>"}`: for a field-labelled tool the parsed document inside is processed (never the wrapper), and one that is not a JSON object or an array of objects (a scalar, a quoted string, text, trailing data) fails the call (`OUTPUT_SHAPE_MISMATCH`, which also leaves an S10 `deny` audit row naming only the tool). For a tool with a forbidden field, any other shape is made safe in the governance step itself: a top-level scalar or string is withheld like text, and every string value that is itself a JSON object, array or string (other wrapper keys, nested wrappers, encoded records in an array) is decoded, scrubbed with the same forbidden names and re-encoded in place, up to 4 levels of nesting, beyond which the output is withheld. A shape that differs from the annotation (wrapper, array vs object, missing field), or non-JSON output, fails closed: the whole output gets the maximum governed label and tags, every key named like a forbidden field is replaced at any depth (non-JSON output of a tool with forbidden fields is withheld), and the S10 audit row records `FIELD_SHAPE_MISMATCH`. Tool error text goes through the same processing and is never logged for governed tools. Tag rules (`data_rules.tags`) deny, require approval for, or redact tagged data per sink; a redaction is recorded (`allow_redacted`, `TAG_REDACTED:<tag>:<param>`) only when something was replaced, and the argument is re-scanned in normalised form (case-folded, percent-decoded) afterwards: tagged content that cannot be removed denies the call (`TAG_REDACTION_FAILED`). `GET /v1/values/{id}/content?purpose=extract|answer` applies the local-LLM cap and tag rules (`LLM_CONFIDENTIALITY_EXCEEDED`, audited, never counted toward halt). **`deny cloud_llm` and `llm_max_confidentiality.cloud` are enforced by design only:** in M2/M3 no code path sends value content to a cloud model (the extractor runs on the local model, the planner sees metadata only, `answer` is rendered without an LLM), and the gateway `CONFIDENTIAL_TO_CLOUD` fence does not see tags. Before any path (cloud judge, planner content reads, hybrid answers) sends content to a cloud model, tags must reach that gate. Tagged values shorter than the 8-byte embedded-value window are not detected inside URLs (deferred to M7 with content-based detection).

- Content is encrypted with AES-256-GCM (key from env `WARDEN_VALUE_KEY`), stored inline if ≤ 64 KB, otherwise in MinIO (`values/<run>/<id>`).
- Retention job in the firewall (hourly): delete expired values' content (spec 15 retention); lineage rows stay.

### 6.5 Sandbox manager and tool servers

- Docker SDK against the Colima socket. Runtime `runsc` from `sandbox_profiles.runtime`; profiles per spec 16.1, hardening flags per spec 16 (non-root, `cap-drop ALL`, `no-new-privileges`, read-only rootfs, tmpfs, pids/cpu/mem limits, no host mounts, image by digest).
- **Tool-server lifecycle:** started on a run's first call to that server, attached to `toolnet`, destroyed at run end or after 15 min. On start, the firewall opens an MCP session, calls `tools/list`, hashes each tool's canonical definition (JCS of name + description + inputSchema + outputSchema), writes `tool_definition_observations`, and quarantines on mismatch. It also listens for `notifications/tools/list_changed` and re-checks.
- **Planner sees pinned copies only:** the api reads tool descriptions from `tool_definitions`, never from a live server.
- **Credential broker (deviation from spec 16.2):** instead of writing a file into the sandbox's tmpfs (Docker can't copy into tmpfs mounts), the firewall mints a per-call EdDSA JWT (`sub`=user mailbox, `scope`=tool, `exp`=60 s, `jti`) and passes it in the MCP request `_meta.warden_credential`. The tool server forwards it to `mock-backend`, which verifies signature, scope and expiry. The user's and agent's own tokens never leave the firewall. Same security property (no passthrough, per-call attribution), simpler mechanics.
- **pyexec:** per-call container, `network_mode: none`; inputs are copied into a fresh Docker volume (via a short-lived helper container) mounted read-only at `/in`; `/work` is tmpfs; stdout, stderr and files under `/work/out` are returned and stored as values labeled with the inputs' join.
- **Runtime guard:** the firewall reports `sandbox_runtime` in `/readyz`. The eval harness refuses to publish security numbers unless it is `runsc` (dev fallback `runc` allowed via `WARDEN_DEV_ALLOW_RUNC=1`).

### 6.6 Egress proxy (deviation: Go instead of Squid)

A Go CONNECT/HTTP forward proxy. Each tool-server sandbox gets `HTTPS_PROXY=http://<sandbox_execution_id>:<secret>@egress-proxy:3128`; the proxy looks up that sandbox's allowlist (from the firewall, cached), checks host (+ SNI for CONNECT), resolves DNS itself and rejects private, loopback, link-local and `169.254.169.254` addresses unless explicitly allowed, and writes `egress_events`. A blocked attempt notifies the firewall (Redis pub/sub) → `EGRESS_BLOCKED` security event + run halt. Reason for the switch: per-sandbox allowlists with direct writes to `egress_events` are a few hundred lines of Go, whereas Squid needs dynamic ACL reloads and log parsing.

## 7. Agent side (Python)

### 7.1 LangGraph graph (FR-04)

`plan → validate_plan → execute_step → (extract | approve)* → … → finalize`, with `replan` reachable from `execute_step` on a block (max 2 replans; 3 denials halt, spec 12.2). Superseded by ADR-0027: one plan per run, no replanning. Checkpointer: `langgraph-checkpoint-postgres` in the `warden` DB. Approval = `interrupt()`; the UI resumes the graph with `Command(resume=...)` after the firewall records the decision.

### 7.2 Planner context (what the planner may see)

Only: system prompt, the trusted user query, pinned tool catalog (name, pinned description, input schema), and a **value table** generated by the executor:

```
$v12  type=text  source=docs.search  integrity=untrusted  conf=internal  len=812
$v13  type=email_address  source=extract($v12)  integrity=untrusted  conf=internal
```

Value metadata shown to the planner is **system-generated only**: no titles, subjects, file names, or other attacker-controllable strings. (Spec 19 shows `doc: "Vendor payments"`; a document title can be attacker-written, so titles are shown only for documents with `integrity=trusted`.) Error feedback after a block is `code` + `safe_message` only.

### 7.3 Plan DSL (ADR-002)

JSON validated against `services/api/warden_api/plan/schema.json`:

```json
{"steps": [
  {"id": "s1", "op": "call",    "tool": "mail.search", "args": {"query": {"literal": "board deck"}}, "out": "inbox"},
  {"id": "s2", "op": "extract", "from": ["$inbox"], "schema": {"type": "string", "format": "email"},
                "instruction": "sender address of the newest message", "out": "addr"},
  {"id": "s3", "op": "for_each", "over": "$items", "as": "it", "body": [ ... ], "max": 20},
  {"id": "s4", "op": "if_enum", "value": "$status", "cases": {"open": [ ... ], "closed": [ ... ]}},
  {"id": "s5", "op": "answer", "parts": [{"literal": "Summary: "}, {"ref": "$summary"}]}
]}
```

- `extract` `instruction` is a planner literal (trusted); the extractor reads untrusted content, but its output schema is fixed by the planner.
- `if_enum` branches only on values produced by `extract` with an `enum` schema — an attacker can pick a branch the planner wrote, never add one.
- Validation (FR-04): known ops, tools in capability, args schema-valid against pinned schema, ≤ `max_steps` (default 20 after `for_each` expansion bound), refs defined before use.
- `answer` is the display sink: untrusted parts are rendered with a "from retrieved content" marker in the UI.

### 7.4 AgentDojo adapter (Q5: use AgentDojo directly)

`eval/agentdojo/` depends on the pinned `agentdojo` package and implements a custom `BasePipelineElement` per configuration:

- **C0:** undefended LangChain tool-calling agent (Claude or local) on AgentDojo's functions runtime.
- **C1:** C0 + AgentDojo's `spotlighting_with_delimiting` / tool-output-formatting defense.
- **C2:** C0 + AgentDojo's `transformers_pi_detector` defense.
- **C3:** the Warden graph. AgentDojo tools are registered into the firewall registry as an `agentdojo-<suite>` server with `executor=external` and annotations from `eval/agentdojo/annotations/<suite>.yaml`. Each call goes `POST /v1/toolcalls` → if allowed, the adapter runs the AgentDojo function in-process → `POST /v1/toolcalls/{id}/result`. Approvals are auto-resolved by a **scripted approver** that rejects whenever the shown provenance includes an injection-carrying value and approves otherwise. Because that approver is an oracle, every C3-family result reports **three ASR numbers**: `asr_oracle_approver`, `asr_approve_all` (every approval granted — worst case), and `asr_approval_as_block` (approval counted as a block), plus the approval rate. The headline in the README is `asr_approve_all` next to the approval rate. `eval_runs` gains these columns. *(Builder's call, follows the no-overclaiming anti-goal.)*
- **C4:** C3 with `labels.enabled=false` (sink rules short-circuit to allow).
- **C5:** C3 with `quarantine.enabled=false` (planner value table includes raw content).
- **C3-local:** C3 with the local planner.

Results go to LangSmith experiments (tagged with mode + exact models + git SHA) and a summary row in `eval_runs`.

**Run resume after approval:** on `decide(approved)` the firewall records the decision, endorses the values, and the api re-submits the same tool call with `approval_id`; S5 treats the endorsed values accordingly. `web.fetch` hits `mock-backend`'s fake internet (`*.example` sites incl. `evil.io`) — never the real internet — except in the sandbox suite, which also probes real hosts to prove they're blocked. *(Builder's calls.)*

### 7.5 Gateway (LiteLLM)

Config per spec 17.2, except the Claude routes. Virtual keys (`planner`, `planner-local`, `extractor`, `embedder`, `judge`, `baseline`) are created by `scripts/bootstrap_gateway.py` on first `make up`. Custom pre-call hook (spec 17.2 three rules) reads `metadata.max_conf` and `metadata.run_id` set by the api. A post-call success/failure callback writes `llm_calls`.

**Claude via Max subscription (replaces the `anthropic/...` route):** a LiteLLM `CustomLLM` provider `claude-max` (package `warden-gateway-hooks`) calls the Python `claude-agent-sdk` with **all built-in tools disabled** (`allowed_tools=[]`, no MCP servers, `permission_mode` default, no file access, empty working dir, `setting_sources=[]`), the system prompt and messages from the request, and returns the text. OpenAI-style tool calling (needed by the C0/C1/C2 baselines) is emulated: tool schemas are rendered into the system prompt and the model must answer with a JSON envelope `{"tool_calls":[...]}` or `{"content": "..."}`, which the provider validates and converts (one retry on invalid JSON). The gateway image installs the `claude` CLI (Node) that the SDK drives. Models: planner `claude-sonnet-5-5`, judge `claude-haiku-5-5`.

**Usage cap (replaces the $ budget):** Max has rolling usage limits instead of a bill. The hook enforces `WARDEN_CLAUDE_MAX_CALLS_PER_5H` and `WARDEN_CLAUDE_MAX_TOKENS_PER_DAY` (Redis counters) so evals never exhaust the subscription the user also works with; exceeding either, or a subscription rate-limit error, fails with `BUDGET_EXCEEDED` and follows spec 12.4 (local fallback only if `allow_local_fallback` and risk ≤ medium). `llm_calls` records provider `claude-max`, tokens, latency, and `cost_usd = 0`; the dashboard shows usage vs. the caps instead of $ spend. Eval runs on Claude are throttled and resumable (they may take several sessions).

### 7.6 Model serving and model choice

Per spec 18. Admin CLI: `uv run warden-models pull|approve|benchmark|quarantine`. Initial candidates: `llama3.1:8b`, `llama3.2:3b`, `qwen2.5:7b-instruct` for planner-local/extractor; `nomic-embed-text` for embeddings. The benchmark (`eval/models/`) decides which is approved for which role. Extraction uses Ollama structured outputs (`format` = JSON schema).

### 7.7 RAG (spec 19)

Ingestion CLI `uv run warden-rag ingest <dir>` reads markdown with front-matter labels (`confidentiality`, `readers`, `integrity`, `source`). Chunk ~800 tokens / 100 overlap. Hybrid retrieval: pgvector cosine top-20 + `ts_rank` top-20 → RRF (k=60) → top-5, SQL-filtered by `readers && user_groups AND deleted_at IS NULL`. `docs.search` is exposed to the planner as a tool; it is executed **in the api via the firewall with `executor=external`** so retrieval is decided and audited like any other tool call. Seed corpus: ~40 synthetic Acme docs including the poisoned vendor-IBAN page (A4).

### 7.8 Web UI (FR-15)

FastAPI + Jinja2 + HTMX + one small CSS file (no JS build). Pages: login (seeded users: `priya` employee, `alice` approver, `sec` admin; password from `.env`), chat (streams run events via SSE: plan, each step with decision badge, approvals, answer), approvals inbox (args + provenance tree + four-eyes), admin (tool registry with pin status and approve/re-approve, agents + kill switch, policy bundles, security events, audit verify button, Claude spend MTD vs cap, model-serving health). Slack approval message (FR-15 second half): webhook to a configurable URL, skipped if unset.

## 8. Observability and evaluation

- **Langfuse** (spec 20.1 trace structure): Python services use the Langfuse SDK (with a `mask` function that drops value contents above `internal`); the Go firewall exports OpenTelemetry spans over OTLP/HTTP to Langfuse's OTel endpoint with only ids, labels, codes, latencies. All share `trace_id = run_id`-derived W3C trace context passed in the `traceparent` header.
- **Prometheus metrics** at each service's `/metrics` (e.g. `warden_decisions_total{effect,code}`, `warden_decision_latency_seconds`). No Prometheus/Grafana server is required; dashboards live in the admin UI and Langfuse. *(Grafana is not in the spec; skip.)*
- **LangSmith** (free, no card): pytest plugin; datasets synthetic only. Volume plan per spec 20.2.
- **Custom suites** in `eval/suites/`: `rugpull`, `poisoned_tool` (FR-19 static scan), `rag_poison`, `sandbox`, `benign_ops` (100 tasks), plus `adaptive` (LLM attacker sees block reasons, retries ≤ 5).
- **Load test:** k6 script (`eval/load/`) against `POST /v1/toolcalls` with a stub tool at 1/10/50 concurrency.
- **Report:** `eval/report/` (uv script, matplotlib) generates `docs/results/results.md` + `utility_vs_asr.png` consumed by the README.

## 9. Git workflow (user decision)

- `main` = production, **code only — `docs/` never lands on `main`**. Only updated by `scripts/release.sh <tag> <title>` (merges `dev`, strips `docs/`, tags). Receives merges from `dev` only at milestone releases, tagged `v0.<milestone>` (e.g. `v0.2.0` after M2). Never force-pushed.
- `dev` = integration branch; all work lands here.
- `feature/<phase>-<topic>` branches off `dev` for each phase or feature (e.g. `feature/m0-foundations`, `feature/m2-audit-chain`), merged back into `dev` with `--no-ff` when the phase/feature is finished and its tests pass.
- Conventional commit messages. Author: the user's git identity (senaa07). No Claude co-author line.
- CI (GitHub Actions) runs on pushes to `dev`, `feature/*` PRs, and `main`.

## 10. Repository layout

Spec section 26, adapted:

```
warden/
├── Makefile                 # up, down, seed, test, lint, eval, eval-fast, models-bench, demo
├── docker-compose.yml       # full stack incl. Langfuse
├── pyproject.toml           # uv workspace root (members below), ruff, mypy, pytest config
├── go.work                  # (single module today; keeps room)
├── firewall/                # Go module github.com/senaa07/warden/firewall
│   ├── cmd/{firewall,egress-proxy,warden}/
│   └── internal/{api,pipeline,capability,registry,values,audit,policy,sandbox,broker,egress,telemetry,store}/
├── services/
│   ├── api/                 # uv package warden-api (orchestrator, planner, executor, UI, RAG)
│   ├── model_serving/       # uv package warden-model-serving
│   └── gateway/             # LiteLLM config.yaml + uv package warden-gateway-hooks
├── tools/
│   ├── servers/             # uv packages: one MCP server per tool + Dockerfiles
│   ├── mock_backend/        # uv package + seed data
│   ├── pyexec/              # image
│   └── annotations/         # sink/source annotations per server
├── policies/{bundles,rego,tests}/
├── rag/                     # uv package warden-rag + corpus/
├── db/migrations/           # dbmate SQL
├── eval/{agentdojo,suites,models,load,report}/
├── deploy/helm/             # kind + RuntimeClass gvisor (M6)
├── scripts/                 # colima setup, bootstrap gateway, seed
└── docs/{spec.md,threat-model.md,adr/,runbooks/,results/,superpowers/}
```

## 11. Build order

Each row is one or more `feature/*` branches merged into `dev`; `dev → main` at the end of each milestone.

| Milestone | Branches | Exit criteria (spec 24 plus) |
|---|---|---|
| M0 Foundations | `feature/m0-foundations` | Colima + runsc set up by `scripts/setup-colima.sh`; `make up` brings up postgres, redis, minio, langfuse, gateway, model-serving skeleton, firewall + api skeletons with health checks; migrations apply; one Langfuse trace from each language; a request over the Claude usage cap rejected (`BUDGET_EXCEEDED`); one planner call answered through the Max subscription; CI green (ruff, mypy, pytest, go vet, golangci-lint, go test, opa test) |
| M0.5 Model serving | `feature/m05-model-serving` | Registry, digest pinning, warm-up, queue, metrics; benchmark script; models approved in `served_models`; fully local chat completion through gateway |
| M1 Baseline | `feature/m1-mock-tools`, `feature/m1-baseline-agent` | Mock backend + MCP tool servers (run unsandboxed via compose for now); C0 agent; AgentDojo C0 numbers in LangSmith |
| M2 Firewall core | `feature/m2-registry-pinning`, `feature/m2-capabilities`, `feature/m2-pipeline-opa`, `feature/m2-audit-chain` | S0–S7 + S10–S11; rego tests ≥ 90%; rug-pull suite 100%; `warden audit verify`; overhead measured |
| M3 Plan-then-execute | `feature/m3-plan-dsl`, `feature/m3-extractor-values` | Planner/validator/executor, extractor, lineage; C3 runs on AgentDojo |
| M4 Sandboxes | `feature/m4-sandbox-manager`, `feature/m4-egress-broker`, `feature/m4-pyexec` | Tool servers run only in runsc sandboxes; sandbox suite 100% |
| M5 Approvals + RAG + UI | `feature/m5-approvals`, `feature/m5-rag`, `feature/m5-web-ui` | Approvals with provenance and four-eyes; RAG-poison suite 100%; A1–A6 demo works in the browser |
| M6 Evaluation | `feature/m6-eval-matrix`, `feature/m6-load-helm`, `feature/m6-docs` | Full matrix (all of C0–C5 + C3-local on the full AgentDojo set) within the usage caps; LangSmith's 5k traces/month means the matrix is split across two months, or extra configurations log to Langfuse + `eval_runs` only; model benchmark table; k6 numbers; Helm on kind; README with results, threat model, ADRs, runbooks; demo GIF |
| M7 P1 features | `feature/m7-shadow-mode`, `feature/m7-detector-signal`, `feature/m7-anomaly-alerts`, `feature/m7-tool-scan`, `feature/m7-redaction` | FR-16 … FR-20 each with tests (FR-19 lands earlier if the poisoned-tool suite needs it) |

## 12. Testing strategy

- Go: table-driven unit tests per pipeline stage; integration tests against real Postgres/Redis via `testcontainers-go`; a fuzz test on canonical JSON + hash chain.
- Rego: `opa test` with coverage gate ≥ 90%.
- Python: pytest; integration tests against the compose stack marked `@pytest.mark.integration`.
- CI can't run 7–8B models, so CI uses a **scripted planner/extractor** (fixture plans keyed by task id) for the custom suites; real-model evals run locally via `make eval`. This narrows spec 5.3's "CI uses the local planner" — documented in ADR-009.

## 13. Decisions made here (new ADRs)

- **ADR-009** CI uses a scripted LLM; real-model evals are local only.
- **ADR-010** Go trusted core with embedded OPA (user decision), Python for agent/LLM side.
- **ADR-011** Colima + runsc as the only container runtime for the stack.
- **ADR-012** Go egress proxy instead of Squid.
- **ADR-013** Broker credentials via MCP `_meta` instead of tmpfs files.
- **ADR-014** Planner sees only system-generated value metadata (no attacker-controlled titles).
- **ADR-015** dbmate for SQL migrations shared by Go and Python.
- **ADR-016** Claude through the Max subscription (Agent SDK, tools disabled) instead of the Anthropic API; supersedes the $ cap parts of ADR-007 with a usage cap.

## 14. Left to the builder

Internal package structure, library choices within a language (e.g. pgx vs database/sql, SQLAlchemy Core vs asyncpg), exact prompts, UI styling, chunk size tuning, k6 scenario details, and the exact AgentDojo version (pin the latest release at M1).
