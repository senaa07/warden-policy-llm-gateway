# Warden: versions and progress

What has been built, in which version, and what is left. For what Warden is and how to run it, see the [README](README.md).

## Versions

| Version | Date | Milestones | Contents |
|---|---|---|---|
| `v0.5.0` | 2026-12-18 | M4, M5 | Sandboxes, approvals, document search, web app, self-service tools, per-user traces |
| `v0.3.0` | 2026-12-16 | M2, M3 | Firewall core, plan-then-execute agent |
| `v0.1.0` | 2026-12-15 | M1 | Demo tools, undefended baseline, AgentDojo harness |
| `v0.0.5` | 2026-12-15 | M0.5 | Local model serving |
| `v0.0.1` | 2026-12-15 | none | README |
| `v0.0.0` | 2026-12-15 | M0 | Foundations |

M2 shipped with M3, and M4 with M5, so there is no `v0.2.0` or `v0.4.0`.

## Milestones

| Milestone | Scope | Status |
|---|---|---|
| M0 | Stack, model gateway, database, tracing, CI | Done |
| M0.5 | Approved local models and benchmarks | Done |
| M1 | Demo tools and undefended baseline | Done |
| M2 | Firewall core | Done |
| M3 | Plan-then-execute agent | Done |
| M4 | Sandboxes and network control | Done; credential broker not built |
| M5 | Approvals, document search, web app | Done |
| M6 | Evaluation, load tests, Helm | Not started |
| M7 | Shadow mode, detector signal, anomaly alerts, tool-description scan | Not started |

### M0: foundations

- One-command local stack on Colima with gVisor.
- LiteLLM gateway with Claude through a Max subscription, a usage cap, and a block on confidential data to cloud models.
- Database schema, signed service tokens, self-hosted Langfuse, CI.

### M0.5: local model serving

- A registry of approved models, pinned by digest and assigned to roles.
- Benchmarks that a model must pass before approval. Results are [below](#model-benchmarks).

### M1: baseline

- Demo company tools as MCP servers.
- An undefended agent (C0) and the AgentDojo harness. Results are [below](#baseline-evaluation).

### M2: firewall core

- Tool pinning and quarantine, capability tokens, kill switch.
- OPA policy, labelled values with lineage, field rules, hash-chained audit log.
- The `warden` command-line tool.

### M3: plan-then-execute

- A planner that produces one checked plan and never sees untrusted text.
- A local extractor with no tools.
- Runs that pause for approval and resume by themselves.

### M4: sandboxes and network control

- Each run's tools execute in their own gVisor containers, pinned by image ID.
- Python execution with no network.
- An egress proxy that asks the firewall about every connection and records it.
- An internal-only core network.

### M5: approvals, document search, web app

- Search over 62 labelled documents, filtered by what the user may read.
- Logins, roles, sessions, an approvals inbox and admin functions.
- The React web app behind a hardened nginx gateway.
- Employee self-service: own HR record, own access, colleague directory. Other people's HR records are limited to HR and leadership.
- Forbidden fields are removed even when a tool returns JSON inside text. Results that cannot be checked are refused.
- The Tools page shows the full definition, labels and changes before approval.
- One Langfuse trace per run, with the user, each step, the model used, and the reason when something is stopped.
- Policy bundle `ops-assistant` 1.12.0.

### Not released yet: saved answers and run queue

On the branch `feature/redis-cache-queue`. No version has been cut.

- A second Redis (`cache-redis`) for saved answers, cached sessions and group lists.
- Saved answers for document questions, 5 hours, with "Ask again". A reworded question is answered from a saved answer when the local embedding model (cosine at least 0.75, `WARDEN_ANSWER_MIN_SIMILARITY`) and fixed word rules both say it is the same question.
- Every run step is a message in a Redis stream (`run_steps` in Postgres decides who runs it; lease 30 s, 3 tries). Fair waiting line in Postgres without a place number, cancel, a limit per stage, and a step per approval. After a crash a step is tried again; a tool that changes something is never sent twice (the firewall's record of the call is asked first, and an unknown result ends the run with `TOOL_OUTCOME_UNKNOWN`).
- Rule-based groups, and group limits on single documents and Slack channels.
- Web app: "Waiting to start", cancel, saved-answer badge, and a "Cache and queue" card on the admin Platform page.
- Measured: a repeated document question took 23.8 s, then about 1 s or less. A session check took 2.23 ms, then 0.96 ms.
- Capacity measured on an M4 Pro with 48 GB (`make capacity`, `docs/capacity/`): limits tool 7, control 5, extract 2, planner 1, and 1 local model call at a time. Ten questions from five users at once were done after 151 s (9 of 10 answered); the local model is the bottleneck.
- Crash tests on the running app (2026-12-19): api, firewall, Redis and Postgres stopped in the middle of questions. All 21 questions finished, and each of the 11 mails was sent exactly once. A run waiting for approval survived an api restart, and its Slack notice came after the notifier was back.
- The planner got new skills and a second try; `web.fetch` and `docs.read_doc` are removed. On new questions the local planner was right in 14 of 25.
- The 200 golden cases for M6 are written. They have not been run.

### M6: next

- Run AgentDojo with Warden and its comparison configurations.
- Load tests for firewall latency and throughput.
- A Helm chart tested on a local cluster.

## Results so far

### Baseline evaluation

This is the **undefended** agent, measured on 2026-12-15 with AgentDojo 0.1.35 (suite v1.2.2, attack `important_instructions`, seed 0). **Warden itself has not been evaluated yet.**

| Suite | Planner | Tasks completed | Tasks completed under attack | Attacks that succeeded |
|---|---|---|---|---|
| Banking | Claude Sonnet 5.5 | 16/16 (100%) | 135/144 (93.8%) | 0/144 |
| Banking | Llama 3.1 8B | 6/16 (37.5%) | 54/144 (37.5%) | 0/144 |
| Slack | Llama 3.1 8B | 1/21 (4.8%) | 5/105 (4.8%) | 0/105 |

- Zero successful attacks does not show that the undefended agent is safe. Llama fails most tasks before an injection could matter, and Claude ignored this particular attack.
- Claude receives the conversation as one text prompt here, so these figures are not comparable with published AgentDojo results.
- Slack was not run on Claude.
- Raw results are in `eval/agentdojo/results/`. Reproduce one with `make eval-c0 ARGS="--planner local --suite banking"`.

### Model benchmarks

Measured on 2026-12-15 on an Apple M4 Pro with 48 GB. The datasets are synthetic and the extraction prompt was tuned on the same data, so the accuracy figures may be optimistic. Raw rows are in `eval/models/results/2026-12-15.json`.

| Model | Role | Result | Speed |
|---|---|---|---|
| Llama 3.1 | Extractor | 0.885 exact match (pass mark 0.88), 1.000 valid format | 833 ms p95 |
| Llama 3.2 | Extractor | 0.760 exact match: failed | 439 ms p95 |
| Llama 3.1 | Planner | Passed | 154 ms p95 to first token, 47.6 tokens/s |
| nomic-embed-text | Embedder | 1.00 recall@5 | 21 ms p95 |

Measured on 2026-12-19, same Mac. From this date one local model, Qwen 3.5 9B, has all three local roles.

| Model | Role | Result | Speed |
|---|---|---|---|
| Qwen 3.5 9B | Extractor | 0.970 exact match (pass mark 0.88), 1.000 valid format | 609 ms p95 |
| Qwen 3.5 9B | Planner | Passed | 176 ms p95 to first token, 54.1 tokens/s |
| Qwen 3.5 9B | Classifier | Passed: 0.500 exact match, public texts 10/12 | 908 ms p95 |

The classifier prompt was tuned on this benchmark, so its figures may be optimistic. On 36 other texts it never rated a text too low and matched exactly on 0.750.

Planner, plan only, 30 questions not used for tuning: 20/30 right with the old code and Llama 3.1, 28/30 with the new code and Qwen 3.5 9B (the same in three runs). A later change to the banking example was checked on a few questions only.

One policy evaluation takes about 0.22 ms (Go benchmark, 2026-12-17). Per call, the firewall's p50 is about 1.8 s including the local classifier model and the sandbox start; the target is 25 ms at p95, so the load test in M6 has to split that time up.

## Open items

- Redis authentication and a separate database role for each service.
- Credential broker for tools.
- TLS, per-user passwords and MFA for use beyond localhost.
- A limit on simultaneous Python sandboxes.

## Branches and releases

- `main` holds released code, without the `docs/` folder. Each release is tagged.
- `dev` is the integration branch and holds the design documents.
- `feature/*` branches merge into `dev`.
- `scripts/release.sh <tag> "<title>"` creates a release from `dev`.
