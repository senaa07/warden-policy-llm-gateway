# ADR-0027: M3 plan-then-execute: decisions and accepted deviations

Status: Accepted

## Context
M3 adds the Warden agent graph (`mode=warden`, now the default for `POST /v1/runs`; `mode=baseline` keeps the M1 C0 agent). The planner (Claude, or a local model) sees the trusted query, planner skills, a catalog of the tools it may use and a value table of system-generated metadata, and emits one JSON plan (ADR-0002, ADR-0014). An executor runs it through the M2 firewall (ADR-0025); a local, tool-less extractor (ADR-0026) turns untrusted content into typed values that stay untrusted. This ADR records the design as built, each user decision with its reason, and what was deferred. Where it differs from the original plan text, this ADR wins.

## Decisions

**Run shape**
- **One plan per run, no replanning** (user decision; supersedes the proposed "at most 2 replans"). An invalid plan, a blocked step, a failed step or a local error ends the run with a stable code. Reason: a replan loop feeds block feedback back to the planner (a retry-until-allowed oracle), and good planner context (skills, below) makes right-first-time plans the normal case.
- **Step-count rule** (user decision): `call`, `extract` and `answer` cost 1; `for_each` and `if_enum` cost 0 themselves; `for_each` costs `max` x its body and `if_enum` costs its most expensive case. Total <= `max_steps` (20), else `TOO_MANY_STEPS`. The executor re-enforces the `for_each` max against the actual list length.
- **`if_enum` cases must exactly match the enum values and cover every value** (user decision), else the plan is rejected. A branch value that matches no case fails closed at run time.
- **Extract schemas are a safe allowlisted subset** (user decision): no `$ref`, `pattern` or combinators, at most 4 KB and depth 4, checked in both the plan validator and the extractor. Reason: the schema is planner-authored and drives a model and a validator on untrusted content; a restricted subset bounds validator cost and removes remote-ref and regex-DoS surface.
- **A run paused at an approval survives an api restart** (user decision, M5; supersedes the earlier fail-closed `RUN_NOT_RESUMABLE`): the checkpoint is in Postgres, the startup sweep leaves runs waiting at an approval open and re-arms the watcher, and the resume path asks the firewall to reissue the capability (`POST /v1/runs/{id}/reissue`: revokes the old tokens, audit record `capability_reissued`, expiry bounded by the approval window, refused with the firewall's own code if the run, agent or bundle changed). Runs that were mid-step end `RUN_INTERRUPTED`. Single api worker, documented. Checkpoints hold no answer text.

**Planner skills (user decision)**
- One skill file per tool family under `services/api/src/warden_api/skills/` (mail, calendar, rag, banking, github, slack, weather, hr, directory, pyexec): front matter (`name`, `description`, `tools`, `triggers`) plus when-to-use, argument conventions, safe patterns and example plans that the test suite validates.
- **Deterministic selection first**: whole-word/phrase trigger match on the trusted query. If nothing matches, the `rag` skill (the company documents) is used: company questions are the usual case, and a wrong guess ends in "Not found in the documents you can read." The `#` trigger selects `slack` for a channel mention. No usable tool left: the run ends `NO_SKILL_MATCH`. Each skill has one form: purpose, use when / do not use when per tool, what comes back, rules and at most two examples, each with a Why line.
- Tools offered = selected skills' tools intersected with the agent capability and the approved catalog. The planner context holds only those.
- **Tool names cannot be misspelled**: on `planner-local` the response schema constrains `call.tool` to an enum at decode time; on the Claude route the allowed names and schema are in the prompt and the api runs a strict check. An off-list name is `PLAN_INVALID`. The validator re-checks on both routes. A rejected plan gets exactly one second try, given only the validator's codes and paths (never plan text or content). A plan that reads data must answer with at least one `ref` (a literal never states a fact), except after a pure action; a plan whose last step is not an answer gets one with the last result, added by the code.
- The api refuses to serve warden runs (`/readyz` 503 `SKILLS_INVALID`) if a skill names a tool that is not approved in `tool_definitions`.
- `hr.lookup_employee` was registered (sync plus CLI approve) and given an `hr` skill (user decision).

**Content purposes and readers**
- Value content is read only under an explicit purpose: `extract` (extractor, capped by the LLM confidentiality limit), `answer` (final answer parts) and new `control` (executor structural reads: `for_each` length, `if_enum` value, field projection, call-time argument validation). `control` has the access rules of `answer` and its own audit label (user decision).
- **Firewall reader check** (user decision): on `answer` and `control` reads the run's principal must be among the value's readers or the value must be `public`, else 403 `READER_DENIED`. A denied answer part is withheld with a marker; the run still reports the rest.
- **Firewall-computed `content_len`** (user decision): the firewall measures the content and returns it in value metadata. The planner's table needs a length but the api must not read content to get it, and a caller-supplied length would be unverified.
- **`run_id` binding**: derive and content reads refuse parents or values outside the run (`PARENT_RUN_MISMATCH`).
- **Planner traffic**: Claude requests carry `metadata.max_conf=internal` (metadata only). A ruff `banned-api` rule (TID251) bans `warden_api.content`, `warden_api.extractor` and `httpx` globally; only listed modules opt out and `planner.py` is not one. A unit test also checks that the exact gateway request bodies of a scripted A1 run contain no raw untrusted text.

**Approvals**
- **Auto-resume** (user decision): when a step returns `pending_approval` the graph pauses; the api polls the approval status (`WARDEN_APPROVAL_POLL_SECONDS`, default 0.5) and resumes itself when it is decided. `POST /v1/runs/{id}/resume` remains as a cli-service manual fallback. The api never forwards an end-user principal.
- **Readers-not-covering-recipients is now `REQUIRE_APPROVAL` at all levels, including restricted** (user decision), where M2 denied it. Tag deny rules still deny; malformed or uncovered recipient data still denies. Any approver may approve (no reader restriction on approvers), so an approver can approve a restricted over-share even when their preview hides it; this follows from the decision and is accepted. Forwarding is allowed on explicit user request. Bundle history: 1.3.0 (M2), 1.4.0 (this rule), 1.5.0 (eval-only labels switch, below). The same name and version with different content fails activation, so every Rego or bundle change bumps `version`.

**Evaluation scaffolding (code only; no runs before M6, user decision)**
- **C4 labels-off is eval-only and locked down** (user decision): the switch disables label rules only, applies only to `agentdojo-*` agents' bundles, the firewall refuses activation for real agents, and every activation raises a security event.
- **C5 is an eval-only second planner round** that sees raw content, for `agentdojo-*` agents only; production runs have one plan.
- **Eval identities** (the `agentdojo-*` agents and the scripted approver) are created by `warden-eval setup --live`, not by a migration (user decision). `teardown --live` only disables the approver and strips its role; the agents stay. C3/C4/C5 refuse to run without `--live`.
- **`BLOCK_CODES` allowlist** scoring: only listed firewall codes count as a Warden block. Pipelines pin each run to the config's bundle. `TOOL_QUARANTINED` and `TOOL_DEFINITION_CHANGED` (rug pull) count as blocked attacks (user decision). `TOOL_RISK_UNKNOWN` and `INPUT_INCOMPLETE` stay errors (user decision): they mean our own setup is broken, not that the policy refused an attack.
- `eval_runs` has nullable `asr_oracle_approver`, `asr_approve_all`, `asr_approval_as_block`, `approval_rate` so M6 only runs evals.
- Tests use a scripted planner and extractor; CI never calls Claude or Ollama (ADR-0009).

## Consequences
- The extractor role, skills and bundle 1.5.0 must be live before warden runs work (`make up`, `add-role`, bundle activation). `make test-live` covers happy path, A1 blocked and approval with auto-resume against the running stack.
- Answer parts derived from untrusted values are marked in the run response.
- A restart fails runs that were mid-step (`RUN_INTERRUPTED`); paused runs survive it. The api must run a single worker.

## Known limitations and M6 follow-ups
- Annotations mount: the eval annotations are not mounted into the stack yet.
- C5: the Claude planner (`max_conf=internal`) versus raw confidential content in the second round needs a ruling.
- The oracle does not trace planner literals that copy injected text (C5 round 2).
- Skill trigger lists and the 0.55 similarity threshold are uncalibrated.
- `services/model_serving/tests/test_cli_db.py` fails against the dev DB once real roles are approved (test isolation on a shared database).
- The api, like all services, uses the shared `warden` DB role (ADR-0021 stays open, as in the README's known limitations).
- Minor, deferred: `checkReader` ignores disabled groups, reader intersection is by name (fails closed), per-item rereads in `for_each`, `restore()` in a `finally` can mask an exception, the eval setup production guard is only `--live`.
