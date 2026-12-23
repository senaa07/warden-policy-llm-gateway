# ADR-0025: M2 firewall core: decisions and accepted deviations

Status: Accepted

## Context
M2 builds the Go firewall: tool registry with definition pinning, capability tokens and kill switch, labeled value store with lineage, the OPA decision pipeline (S0-S7, S10-S11), firewall-executed MCP calls with per-call credentials, approvals, data governance, planner-literal classification, a hash-chained audit log and the `warden` CLI. The spec left several choices open and some user decisions deviate from the spec. This ADR is the one place that records all of them.

## Decision

### Topology and the C0 baseline
- The firewall joins `toolnet` and is the only caller of the tool servers on the M2 path.
- **C0 direct-path bypass (user decision).** The `api` stays on `toolnet`, and keeps the dev credential signer, for `mode=baseline` only. This is an accepted bypass limited to the undefended baseline, which is the bar Warden is measured against. Nothing else may call tool servers directly. (ADR-0024 expected the `api` to leave `toolnet` in M2; that is superseded.)
- Dev keys (capability, broker, value, tool signing) live in `env.example`. The broker key is the same dev key as `TOOLS_DEV_SIGNING_KEY`, so `mock-backend` verification is unchanged. Real key management is out of scope until M4.
- `image_digest` is a placeholder until M4. Overhead is measured in M6 (M2 has micro-benchmarks only).

### Plan proposals 1-6, as confirmed
1. The firewall re-runs `tools/list` before every call to a server (and on `list_changed`). A server that sends no notification is still caught.
2. A changed approved tool becomes `quarantined`; the new definition is stored as `version+1`, `pending_review`. Nothing auto-approves; `warden tools approve` re-pins.
3. Admin calls carry the `cli` (or `api`) service token plus `X-Warden-Principal`; the firewall checks `attributes.roles` for `admin` (registry, policy, kill switch, audit) or `approver` (approvals). The `api` must never forward an end user's principal header.
4. An approval endorses the untrusted arguments for one resubmitted call only (same tool, same argument digest) and is consumed on use. The stored value is not permanently endorsed.
5. `policies/bundles/ops-assistant.yaml` is the bundle; activation uploads the Rego to the object store (`policy/<sha>.tar`) and points `agents.policy_bundle_id` at it.
6. The weather tool server has a toolnet-only `POST /admin/rugpull {"on": bool}` that changes its description at runtime and publishes `list_changed` to subscribed clients. The env switch stays. (Superseded by ADR-0028: the runtime toggle is removed; the rug-pull demo is a poisoned image update.)

### Runs, capabilities and halting
- **Pin per run.** A run is pinned to the policy bundle active when it was created (`runs.policy_bundle_sha`) and keeps deciding under it; later activations apply to new runs. A pinned bundle that cannot be loaded denies (`RUN_BUNDLE_UNAVAILABLE`).
- **Start is single use.** `POST /v1/runs/{id}/start` mints the capability once (409 afterwards) and requires the run's bundle to still be the agent's active one.
- **Start after end (user decision).** `End` on a never-started run sets `runs.ended_at`. A later `Start` answers 409 `RUN_ENDED` and mints nothing. `RUN_ENDED` is a run-lifecycle answer, not a tool-call decision, so it never counts toward the halt.
- **M3 obligation.** The `api` creates the `runs` row and must set `runs.policy_bundle_sha` to the agent's active bundle at creation. The firewall refuses to start a run whose pin is not the active bundle (`BUNDLE_CHANGED`). Until M3 the demo script inserts the row directly.
- **Capability header.** The token travels in `X-Warden-Capability: Capability <token>` because the service token owns `Authorization`. The firewall consumes it and never forwards it.
- **Only policy denials count toward the halt** (default 3 per run). Verdicts of the registry, argument and policy rules count; infrastructure failures (Postgres, Redis, OPA, object store, MCP session) deny the call but never count, so an outage cannot halt runs. Unauthenticated denials never touch run state. `TOOL_DEFINITION_CHANGED` halts immediately.

  | Counts | Does not count |
  |---|---|
  | `TOOL_UNKNOWN`, `TOOL_QUARANTINED`, `TOOL_DEFINITION_CHANGED`, `ARGS_INVALID`, `VALUE_NOT_FOUND`, `VALUE_EXPIRED`, `RECIPIENT_UNPARSEABLE`, every OPA deny (incl. `TAG_DENIED`), `APPROVAL_REJECTED`, `APPROVAL_MISMATCH`, `TAG_REDACTION_UNSUPPORTED`, `TAG_REDACTION_FAILED` | `*_UNAVAILABLE`, `LABEL_RESOLUTION_FAILED`, `CAPABILITY_REVOKED(_UNKNOWN)`, `RUN_HALTED`, `APPROVAL_TIMEOUT`, `LLM_CONFIDENTIALITY_EXCEEDED`, execution failures, `BUDGET_EXCEEDED`, `UNAUTHENTICATED`, `CAPABILITY_INVALID`, `RUN_NOT_FOUND`, `RUN_ENDED` |

  - **`VALUE_EXPIRED` counts (user decision).** A reference to content that retention removed is treated like a missing value (`VALUE_NOT_FOUND`): repeated attempts to use data the run should no longer reach halt it. This reverses the first draft, which called it a stale reference.
  - `BUDGET_EXCEEDED`, `UNAUTHENTICATED`, `CAPABILITY_INVALID` and `RUN_NOT_FOUND` are not verdicts on a call's content: the budget is a separate limit, the other three come before a run or caller is established.
  - **A new tool is `TOOL_UNKNOWN`, not a rug pull.** Spec 21.1 covers definition changes of a pinned tool. A tool that appears on a server is unknown until synced and approved, counts as a denial and raises no `rug_pull` event (rug-pull suite case E).

- **Runs-column ownership exception.** The `api` owns the `runs` row, but the firewall writes `runs.status` (halted, waiting_approval) and `runs.denials_count`, because the halt must commit in the same transaction as the denial that caused it.
- **Capability revocation keys (user decision).** A revoked jti is one Redis key `warden:revoked_jti:<jti>` with a TTL equal to the token's remaining lifetime (at most 15 minutes, at least 5 seconds), so revocations expire with their tokens and never accumulate. S1 checks it with `EXISTS`; a Redis error yields `CAPABILITY_REVOKED_UNKNOWN` (deny, not counted). S1 also refuses any token of a run whose `ended_at` is set, before spending budget, so a revocation written under an older scheme is never needed after a deploy. The agent-level kill switch stays a set, `warden:revoked_agent`, with no expiry: a future unsuspend operation **must** `SREM` the agent from it, or the agent stays dead (fail closed).
- **Single-instance assumption.** Startup recovery, the retention job, the anchor job and the sweeps assume one firewall process. Racing replicas would be wasteful, not unsafe (conditional updates, unique anchor days), but this is not tested.

### Execution
- **Definition pinning scope (Task 1 #12).** The pinned hash covers name, description, input schema and output schema. `title`, `annotations` and `_meta` are **not** pinned, so a change to them is not detected as a rug pull. They are display and hint fields the policy never trusts for a decision.
- **Approving changes.** `warden tools approve --all` approves only first versions of tools that were never approved. A changed definition (a new version of a tool with an approved or quarantined predecessor) is skipped with a message and needs its explicit id; the CLI prints the description and input-schema diff against the previous version before approving it.
- **Broker credentials are scoped per tool.** Scope is the exact `<server>.<mcp_tool>`; tool servers refuse any other scope. There is **no `jti` replay registry**: a credential can be reused within its 60 s lifetime.
- **Crash recovery.** A call found `executing` after a restart is marked failed `EXECUTION_INTERRUPTED` (never retried) and the run continues; external calls whose result never arrives fail `EXTERNAL_RESULT_TIMEOUT`. Recovery runs before the firewall serves and fails startup if it cannot.

### Approvals
- `REQUIRE_APPROVAL` creates a `pending` approval and answers `pending_approval`. Decided through the admin API or `warden approvals decide`. Four-eyes (decider is not the run's user) and the 10-minute timeout (`APPROVAL_TIMEOUT`) are enforced in the firewall; the interrupt and UI come in M3/M5.
- Endorsement covers one call (proposal 4). `APPROVAL_REJECTED` and `APPROVAL_MISMATCH` count toward the halt; timeout does not.
- **A4 deviation from spec A4/7.2.** An untrusted IBAN on a critical transfer (`banking.schedule_transfer`) is a hard deny (`SINK_INTEGRITY`), not an approval. The spec says approval with provenance. The user decided that a poisoned recipient on a critical tool is never approvable. Recorded in the bundle and the Rego tests.
- Spec 11 vs 13.2: the real bundle turns `SINK_INTEGRITY` into `REQUIRE_APPROVAL` under `when_untrusted_in_sink` (13.2). The spec 11 three-reason example only holds with an overridden tier.

### Labels and data governance
- **Database-write attackers are out of scope for value labels** (user decision). Labels are not bound into the AES-GCM AAD; the hash-chained audit log is the tamper evidence, not the `values` table.
- Field labels, forbidden fields, tags and LLM caps are bundle/annotation data. Forbidden fields (`national_id`) are replaced by a `<field/>` placeholder before anything is stored, returned, logged or traced. Tag rules deny, require approval, or redact (`<tag/>`) per target (`external_recipient`, `url`, `any`); a redaction that cannot be performed (`TAG_REDACTION_UNSUPPORTED`, `TAG_REDACTION_FAILED`) denies and counts toward the halt.
- HR readers are `group:hr`. The reader check (`READER_NOT_ALLOWED`) on tool arguments is **not wanted** (user decision); readers still gate approval previews and content reads.
- **Content-based PII detection is deferred to M7** and will reuse the same placeholder redaction, as `<name/>`, `<phone/>` and so on (one self-closing element named for the kind of PII). Forbidden fields use `<field/>` and tag redactions `<tag/>`.
- **`deny cloud_llm` and `llm_max_confidentiality.cloud` are enforced by design only** in M2/M3: no content path to a cloud model exists. A gateway tag check must be wired before any such path exists (M7 at the latest).

### Planner literals
- A literal the planner writes is never auto-public. It is classified by rules first, then a local model (`llama3.1:latest` through the gateway `classifier` key, tags-first prompt, structured output). The model can only **raise** the label; any failure labels the literal `internal` + `unclassified` (fail closed). A sensitive literal to an external sink requires approval by default.
- Acceptance scoring: safety score (level at or above, tags a superset) with bar 0.7, plus a public guard of 0.6. Live result for `llama3.1:latest`: safety 0.812, public guard 9/12, exact match 0.281 (exact is recorded, not gated). `WARDEN_LITERAL_CLASSIFIER_MODEL=llama3.1:latest` keys the result cache.
- Redaction on a planner literal replaces only the spans a rule detected (the whole literal when only the model flagged it). **No literal text is written to the audit log**: a salted keyed fingerprint stands in. Non-public literals are sealed in `tool_calls.args_refs` and revealed only through the reader check.

### Audit, anchors and retention
- Decisions are written ahead of execution into per-run hash chains. `warden audit verify` recomputes every chain and every stored daily anchor; it exits 1 and prints the first broken link. A job (hourly check) anchors every closed, unanchored UTC day, catching up missed days. `warden audit anchor` is the manual twin.
- **Anchors are append-only (user decision).** A trigger (migration `20261217000006`) rejects UPDATE, DELETE and TRUNCATE on `audit_anchors`; re-anchoring an existing day is refused (primary key, 409 `ALREADY_ANCHORED`). `warden audit verify` reports a closed day that has decisions but no anchor as an anchor break, so deleting an anchor (trigger disabled by a superuser) is detected, not silent. Remaining limitation: anchors live in the same database as the decisions until they are exported (M7); someone who can rewrite both and disable triggers is not caught.
- **Midnight race and grace window.** A day D is anchored (and a missing anchor counts as a break) only once `now >= D+1 00:00 UTC + 10 min` (`audit.AnchorGrace`). `decided_at` is stamped inside the write-ahead transaction, which commits in milliseconds, so 10 minutes after midnight every row of D is committed and the heads can no longer change. The anchor job runs once at process start and then hourly (`audit.AnchorInterval`), so `audit verify` treats a missing anchor as a break only from `D+1 00:00 + 10 min + 1 h`, when the job has certainly had a pass; between the grace and that point the anchor is due, not missing. A row that still commits late changes that day's heads and surfaces as an anchor break rather than going unnoticed. `warden audit verify --day YYYY-MM-DD` checks a single day's anchor.
- **Retention job (user decision, design 6.4).** Hourly: an expired value loses its content (`inline_content` nulled or the S3 object removed, `content_expired_at` set) but the row and its lineage (`values.parents`; `value_lineage` for older rows) stay. Reads of such a value answer `VALUE_EXPIRED` (410). Objects under `values/` with no `values` row and older than one hour (rolled-back saves) are removed. `VALUE_EXPIRED` counts toward the halt (see the table). One object that fails to delete does not stop the sweep: the row is skipped, the rest proceed and the errors are returned together.

## Consequences
- ASR on C0 stays 0%; the policy architecture is built in full regardless. Stronger attacks are not chased in M2.
- Known gaps with owners: cloud tag check (M7), PII content detection (M7), image digests and sandboxes (M4), overhead numbers (M6), per-service keys and database roles (ADR-0020/0021), the unsubscribed-client case of the weather `list_changed` (covered by the per-call re-list).
- Evals run only at M6; M2 verification is unit, integration (Postgres, Redis, object store, in-process MCP server) and `opa test` with coverage over 90%.

## Residual risks (bundle 1.12.0: restricted reads, guessed recipients, step outcome)
- A late first request can only be blocked, never doubled. The api asks for the outcome of a step and gets `none` when no row exists yet. If the first
  request is still in its early stages and then arrives, it may run; the step is then taken, so a repeat is refused (`STEP_ALREADY_USED`). The run can
  end as failed although the action happened once. Closing this needs an attempt number sent with the call (not built).
- Whoever holds the api's service token can set `declared=true` on an extract read. The firewall cannot compare the flag with the plan. Such reads are
  audited (`RESTRICTED_READ_DECLARED:<value id>`), need an enabled reader of the value and a bundle with `local_declared`, and never reach `secret` data.
- An external tool that changes something needs its own "started" state before it may be added: today only calls the firewall marks `executing` (sandbox and
  pyexec-free MCP calls) carry `started_at`; `rag.search` is external and only reads, so its `decided` row is closed and a late result refused. A changing external
  tool would be answered `none` or `failed` after it ran.
- Lock order: the outcome route and the call path lock `tool_calls` rows and the `runs` row in that order (run, then calls); the reissue locks run, then the principal.
  A transaction that disables a user must not lock `runs` before `principals`, or it can deadlock with the reissue.
- The label cache is best effort: the change queue is pruned by another worker and ids can commit out of order, so a membership change can be missed until the
  label message or the 30 s limit. Every extract read therefore reads the label fresh; other reads (answer, control, view) may be up to 30 s old after a lost change.
