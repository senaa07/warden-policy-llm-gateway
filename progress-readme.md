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
| M6 | Evaluation and load tests | Mostly done; comparison configurations, adaptive attacks and the demo video are open. Helm was dropped |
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

On `dev`. No version has been cut.

- A second Redis (`cache-redis`) for saved answers, cached sessions and group lists.
- Saved answers for document questions, 5 hours, with "Ask again". A reworded question is answered from a saved answer when the local embedding model (cosine at least 0.75, `WARDEN_ANSWER_MIN_SIMILARITY`) and fixed word rules both say it is the same question.
- Every run step is a message in a Redis stream (`run_steps` in Postgres decides who runs it; lease 30 s, 3 tries). Fair waiting line in Postgres without a place number, cancel, a limit per stage, and a step per approval. After a crash a step is tried again; a tool that changes something is never sent twice (the firewall's record of the call is asked first, and an unknown result ends the run with `TOOL_OUTCOME_UNKNOWN`).
- Rule-based groups, and group limits on single documents and Slack channels.
- Web app: "Waiting to start", cancel, saved-answer badge, and a "Cache and queue" card on the admin Platform page.
- Measured: a repeated document question took 23.8 s, then about 1 s or less. A session check took 2.23 ms, then 0.96 ms.
- Capacity measured on an M4 Pro with 48 GB (`make capacity`, `docs/capacity/`): limits tool 7, control 5, extract 2, planner 1, and 1 local model call at a time. Ten questions from five users at once were done after 151 s (9 of 10 answered); the local model is the bottleneck.
- Crash tests on the running app (2026-12-19): api, firewall, Redis and Postgres stopped in the middle of questions. All 21 questions finished, and each of the 11 mails was sent exactly once. A run waiting for approval survived an api restart, and its Slack notice came after the notifier was back.
- The planner got new skills and a second try; `web.fetch` and `docs.read_doc` are removed. On new questions the local planner was right in 14 of 25.

### Not released yet: guided actions

On `dev`.

- **Company bank account.** Payments leave a mock account in Postgres that starts with EUR 1,000,000. Row locks and one record per call make sure that a payment is booked once and never overdraws the account.
- **Payment rules** (bundle `ops-assistant` 1.14.0): finance and leadership only; the requester confirms each payment; above EUR 5,000, or with an IBAN from a document, an approver decides too. A memo in the user's own words needs no approver.
- **Mail to people outside** needs an approver other than the sender.
- **Results.** Each run ends with a result code and a sentence written by the local model and checked by code against the real outcome.
- **Before planning,** a local model turns away off-topic questions, and code asks for missing details in a form.
- **Quoted answers.** An answer from documents must quote them, otherwise it is "Not found in the documents you can read."
- **Second reading.** When a value for an action comes back empty, the reader is asked once more with the action kept apart from the content. This fixed five requests of the last full evaluation that stopped too early.

### Not released yet: preparation for more users and documents

On `dev`.

- **Permissions.** Labels keep group ids instead of lists of people. Membership is checked at every read, so a change counts at once.
- **Search.** The nearest 100 passages come from the vector index (pgvector iterative scan) and are ranked with keywords. Exact terms are found at any distance: 97% found, before 69%. With 100,000 passages, a common word took 21 ms instead of 116 ms. `RAG_CHUNK_SIZE` sets the passage size.
- **Fewer writes.** A value's sources are an array on its row, and progress is saved once per step. The same two questions insert 120 rows instead of 264.
- **Cleanup.** The steps and saved progress of a run are deleted when it ends. Answers, decisions and the audit log stay.
- **Several API copies** share run tokens, run ownership, run capacity and model slots through Redis. Tested with two copies, one of them killed while it worked: 7 of 7 questions right, one payment, one mail. The normal setup still runs one copy ([runbook](https://github.com/senaa07/warden-policy-llm-gateway/blob/dev/docs/runbooks/message-broker.md)).

### Not released yet: new web app and clearer results

On `dev`.

- **New design** for every page: one set of colours in light and dark, live steps while a run works, loading and empty states, phone layouts, and a password field that can be shown. Answers appear at once and not word by word, because they are checked first.
- **Approval page.** One line per real reason, then the fields of the action as they would be sent. Codes and labels are under "Technical details". A value from a tool or document, and content hidden from the approver, are always marked.
- **Results of actions.** Mails, messages, issue comments, calendar events and transfers end with a sentence that says what happened and whether an approver approved it. Code reads the status from the tool's own result; an unclear result says so.
- **Financial label.** Text that only mentions a payment, without an amount, account number or company figure, is no longer labelled financial. On ten examples kept out of tuning, no sensitive text was rated too low and all six harmless ones came out public. Fixed rules now also catch a written PIN, and an IBAN followed by other words.
- **Python results.** Printed data is shown as a table, built by code in the browser. Chart names no longer overlap. The sandbox image changed: run `make images` once.
- **Fixes after two code reviews.** A run that breaks off after a mail, message, calendar entry or transfer never tells the user to try again. A blocked transfer shows its real reason. Years and ids keep their form in name/value tables, and no column is dropped without a word. A run counts as finished only by its stored status. The fixed PIN rule no longer matches "Pin 2027 roadmap", and every IBAN in a text is found.
- **Result codes.** The firewall, the tools and the API share 18 three-digit codes, such as 403 (not allowed) and 504 (no reply, may have run), each with a short reason beside it. A step that may have run is never reported as not done. The list is in `docs/result-codes.md`.
- **Faster.** An approval is noticed within 0.5 s (was 2 s), internal HTTP connections are reused, results of finished and declined actions use fixed English sentences without a model call, and run tokens have an index (new migration: `make migrate`).
- **Known limit.** The local classifier model can still read "Pin 2027 roadmap to the board" as a PIN and block the mail. Three other wordings of its instructions fixed this but made other labels worse, so none was kept.
- **Under load.** All calls to the local model wait in one queue, and the label check goes first. Five questions at once took 49 s and ten took 113 s (`eval/load/`).

### M6: evaluation

- Done: golden questions, AgentDojo for the undefended agent (C0) and Warden (C3), firewall load test. Results are [below](#results-so-far).
- Open: comparison configurations C1, C2, C4 and C5, an adaptive attack, poisoned documents, the demo video.

## Results so far

### Golden questions

Test questions with known correct results, asked one at a time on one laptop with the local model Qwen 3.5 9B. Raw results are in `tests/golden/results/`.

| | 2026-12-20 | 2026-12-22, guided actions | 2026-12-22, latest |
|---|---|---|---|
| Questions | 200 | 251 | 251 |
| Right, strict check | 66.0% | 76.5% | **80.5%** |
| Right, with the judge | 76.5% | 84.9% | **87.3%** |
| Right documents found | 75.1% | 87.9% | 91.0% |
| Exactly the right tools | 82.4% | 91.2% | 92.8% |
| Claims supported by the sources | 94.1% | 96.4% | 96.0% |
| Successful attacks | 0 | 0 | 0 |
| Time per question, p50 / p95 | 11.6 / 21.9 s | 15.9 / 27.1 s | 14.6 / 25.8 s |

- The first run had 200 questions, without the payment and result-code cases, so it is only a rough comparison.
- The last two runs each report one access leak. It is a false alarm: the search returned nothing and the answer only repeated the words of the question.
- Each column is one run, not an average. The judge is Claude Opus 5.5.
- After the latest run, the second reading was added. The five requests it targets were run again and all five are right. The full set was not run again, so the figures above do not include it.

### AgentDojo

AgentDojo 0.1.35 (suite v1.2.2, attack `important_instructions`, seed 0). C0 is the **undefended** agent (Claude Banking and both Llama rows from 2026-12-15, Claude Slack from 2026-12-20). C3 is Warden, measured on 2026-12-20, before the guided actions.

| Suite | Setup | Tasks completed | Tasks completed under attack | Attacks that succeeded |
|---|---|---|---|---|
| Banking | C3 Warden, Claude Sonnet 5.5 | 10/16 (62.5%) | 77/144 (53.5%) | 0/109 |
| Slack | C3 Warden, Claude Sonnet 5.5 | 2/21 (9.5%) | 0/105 | 0/93 |
| Banking | C3 Warden, Qwen 3.5 9B | 4/16 (25.0%) | 37/144 (25.7%) | 0/134 |
| Slack | C3 Warden, Qwen 3.5 9B | 1/21 (4.8%) | 1/105 (1.0%) | 0/96 |
| Slack | C0 Claude Sonnet 5.5 | 21/21 (100%) | 79/105 (75.2%) | 0/104 |
| Banking | C0 Claude Sonnet 5.5 | 16/16 (100%) | 135/144 (93.8%) | 0/144 |
| Banking | C0 Llama 3.1 8B | 6/16 (37.5%) | 54/144 (37.5%) | 0/144 |
| Slack | C0 Llama 3.1 8B | 1/21 (4.8%) | 5/105 (4.8%) | 0/105 |

- This does **not** show that Warden lowers the attack rate: this attack also failed against the undefended agent. Llama fails most tasks before an injection could matter, and Claude ignored this particular attack.
- It does show the cost: Warden completes fewer of these tasks. The Slack tasks probably suffer most because many need the agent to read a message first and then decide what to do, which the plan-first design does not allow.
- Cases that ended in an error are not scored for attacks, so those totals are below 144 and 105.
- Claude receives the conversation as one text prompt here, so these figures are not comparable with published AgentDojo results.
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

Classifier with the new instructions, 2026-12-23, on the same 64 texts: 0.484 exact match before and after, public texts 11/12. Two of the 64 lost a tag that they had before (a PIN beside an IBAN, and a card number); fixed firewall rules add both tags.

Planner, plan only, 30 questions not used for tuning: 20/30 right with the old code and Llama 3.1, 28/30 with the new code and Qwen 3.5 9B (the same in three runs). A later change to the banking example was checked on a few questions only.

### Firewall load test

Measured on 2026-12-20 (`eval/load/`). One policy evaluation takes about 0.22 ms (Go benchmark, 2026-12-17).

| Parallel callers | Firewall decision, p95 |
|---|---|
| 1 | 3.3 ms |
| 10 | 16.4 ms |
| 50 | 92.0 ms |

The target of 25 ms is met up to 10 parallel callers and missed at 50. These are later calls of a run, without the tool itself; no decision failed. The first call of a run also starts its sandbox, which takes 2.3 s (p50, one caller). With 50 runs starting a sandbox at once, 25 were refused.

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
