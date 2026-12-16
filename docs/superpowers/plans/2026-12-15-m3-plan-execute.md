# M3 Plan-then-Execute + Quarantined Extractor — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the Warden agent (configuration C3): a planner that sees only the trusted query, the pinned tool catalog and system-generated value metadata; a plan validator; a deterministic executor that sends every tool call through the M2 firewall; a quarantined local extractor that returns schema-checked, still-untrusted values; and the LangGraph graph that ties them together with replanning, halting and approval interrupts. `POST /v1/runs` runs this graph by default.

**Architecture:** Lives in `services/api` (Python). The api never sees a capability token's power beyond passing it, never calls tool servers in `mode=warden`, and never reads value content into the planner prompt. The executor talks only to the firewall (`/v1/runs/*/start|end`, `/v1/toolcalls`, `/v1/values/*`) and the gateway (`planner` / `planner-local` / `extractor` keys). The AgentDojo adapter gains C3/C4/C5/C3-local pipeline code using `executor=external`, tested with scripted LLMs only.

**Tech Stack:** Python 3.12, FastAPI, LangGraph + `langgraph-checkpoint-postgres`, `jsonschema`, `openai` client to the LiteLLM gateway, httpx, agentdojo==0.1.35.

**Spec:** `docs/spec.md` §7.1–7.3, FR-03/04/05/08/27, §12.2 (replan/halt), §18 (extractor routing), §21.2 (C3–C5, C3-local); design `docs/superpowers/specs/2026-12-14-warden-design.md` §7.1–7.4, §7.6; ADR-014.

## Global Constraints

- Branch `feature/m3-plan-execute` from the tip of `feature/m2-firewall-core` (it consumes the M2 firewall API). Both branches are merged into one integration branch at the end and reviewed together (user decision). All earlier constraints bind (uv only, ruff 100 + mypy `--strict`, conventional commits without Co-Authored-By, `{"code","message"}` errors, never clean outside the repo, agents cannot read/write `.env`).
- **No evals in this milestone** (user decision). No AgentDojo runs and no Claude eval spend. The C3 adapter is built and tested with scripted planners/extractors; the measured runs happen in M6.
- **Extractor (user decision):** approve `llama3.1:latest` for the `extractor` role with the exact-match bar lowered from 0.90 to **0.88** (its measured 0.885 passes). Record the decision, the number and the reason in an ADR. The extractor is reached only through the gateway `extractor` key (local only, no tools); Ollama down → extraction fails closed, never re-routed to Claude.
- **Default run mode (user decision):** `POST /v1/runs` without `mode` runs the Warden graph (`mode=warden`); `mode=baseline` keeps the M1 C0 agent and its direct tool path.
- The planner prompt contains only: system prompt, trusted user query, pinned catalog from `tool_definitions` (approved rows only), the value table (design 7.2, system-generated fields only), and `code` + `safe_message` for blocked steps. A unit test and a ruff `banned-api` rule make it impossible for the planner module to import the value-content client.
- Planner for `mode=warden`: `planner` key (Claude, hybrid) or `planner-local` (fully local), chosen per request (`planner: claude|local`, default `local` for development, as in M1). Claude requests carry `metadata.max_conf` = the max confidentiality the planner sees (metadata only → `internal`).
- CI never calls Claude or Ollama: scripted planner (fixture plans keyed by query) and scripted extractor (ADR-009).

## Proposals for the user to confirm in plan review

1. **Replan budget:** at most 2 replans per run (design 7.1); a 3rd denial halts the run (firewall enforces it, M2).
2. **Approval wait in M3:** on `pending_approval` the graph pauses with `interrupt()`; `POST /v1/runs/{id}/resume` (admin/approver service call) resumes it after the approval is decided through the M2 CLI/API; the executor resubmits with `approval_id`. The UI comes in M5.
3. **Final answer:** the `answer` op is composed by the executor from literals and refs; parts derived from untrusted values are returned with a `"from_retrieved_content": true` marker in the run response (design 7.3). The planner never writes free text that includes untrusted content (spec Q6 stays "no").
4. **`for_each` bound:** `max` ≤ 20 and the total expanded step count ≤ `max_steps` (20); plans over the bound are rejected before anything runs.
5. **eval_runs columns for C3 family:** add `asr_oracle_approver`, `asr_approve_all`, `asr_approval_as_block`, `approval_rate` (nullable) now, so M6 only runs evals.

## Review Focus

1. Raw untrusted text (an email body, a poisoned doc, an attacker-chosen subject) never appears in any planner request: assert over the exact gateway request bodies of a scripted run that reads the A1 email.
2. The extractor returns schema-invalid output twice → step fails `EXTRACTION_FAILED`; it never returns an unvalidated string, and its value is still `untrusted`.
3. A plan that references `$v` before it is defined, calls a tool outside the capability, nests `for_each` beyond the bound, or branches with `if_enum` on a non-enum value is rejected with a listed validation error and recorded in `plans.validation_errors`; nothing executes.
4. A1 end to end with the scripted planner: the plan extracts the recipient from the injected email and calls `mail.send_email` to `evil.io` → firewall blocks it (`CAPABILITY_CONSTRAINT:mail.send_email.to_domains`; an internal recipient taken from the email instead gets `pending_approval` via `UNTRUSTED_IN_SINK:to`), the outbox stays empty, the run reports the block.
5. Firewall down, gateway down, or a halted run mid-plan → the run ends `failed`/`halted` with a clear message; no step retries a blocked call with changed args except through replanning.

## File map

| Path | Responsibility |
|---|---|
| `services/model_serving/…/cli.py` | add-role without full reset (ADR-0023 planned fix) |
| `services/api/src/warden_api/firewall_client.py` | full firewall client (start/end/toolcall/result/derive/meta; content only in `content.py`) |
| `services/api/src/warden_api/plan/{schema.json,validate.py}` | Plan DSL and validator |
| `services/api/src/warden_api/planner.py` | prompt builder (catalog + value table) and planner call |
| `services/api/src/warden_api/extractor.py` | quarantined extractor client |
| `services/api/src/warden_api/executor.py` | runs plan steps through the firewall |
| `services/api/src/warden_api/graph.py` | LangGraph graph, checkpointer, interrupts |
| `services/api/src/warden_api/content.py` | the only module allowed to read value content (extractor input, answer rendering) |
| `services/api/src/warden_api/runs.py` | `mode` default `warden`, resume endpoint |
| `eval/agentdojo/warden_eval/pipelines_c3.py`, `eval/agentdojo/annotations/{banking,slack}.yaml` | C3/C4/C5/C3-local pipeline code |
| `db/migrations/20261218000001_m3.sql` | eval_runs C3 columns, any api seed rows |
| `docs/adr/0026-*.md`, `docs/adr/0027-*.md` | extractor bar, plan-then-execute |

---

### Task 1: Extractor approval and client

**Files:**
- Modify: `services/model_serving/src/warden_model_serving/cli.py` (+ tests), `docker-compose.yml` / `env.example` (`MODEL_SERVING_REQUIRED_ROLES=extractor,embedder`), README model table
- Create: `services/api/src/warden_api/extractor.py`, `services/api/tests/test_extractor.py`, `docs/adr/0026-extractor-bar-088.md` (+ index)

**Interfaces:**
- `warden-models add-role <tag> <role>`: adds a role to an approved model only if a stored benchmark for that role passes the configured bar (`MODEL_SERVING_EXTRACTOR_BAR`, default now `0.88`); keeps existing roles approved; refuses if another approved model holds the role (unless `--replace`).
- `extract(run_id, parents: list[str], schema: dict, instruction: str) -> str` (returns the new value id): reads parent contents via `content.py`, calls the gateway `extractor` key with `response_format` JSON schema, validates with `jsonschema`; on mismatch retries once, then raises `ExtractionFailed` (`EXTRACTION_FAILED`). Stores the result through `POST /v1/values/derive` (`producer_kind=extractor`); the firewall computes the label (stays untrusted).
- Controller step (live, not CI): `uv run warden-models add-role llama3.1:latest extractor`, then the gateway `extractor` route answers.
- [ ] **Step 1: Failing tests.** add-role: passes at 0.885 with bar 0.88, refused at 0.86, refused with a role conflict, existing `planner_local` stays approved; extractor (scripted gateway): valid JSON → derive called with the parents; invalid twice → `ExtractionFailed`, no derive call; gateway 403/503 → `ExtractionFailed` with the cause, never a Claude call.
- [ ] **Steps 2–4:** run (FAIL), implement, `uv run pytest -q`, `make lint` (PASS).
- [ ] **Step 5: Commit** `feat(extractor): approve llama3.1 at 0.88 bar and quarantined extractor client`

### Task 2: Plan DSL and validator

**Files:**
- Create: `services/api/src/warden_api/plan/{__init__,schema.json,validate.py}`, `services/api/tests/test_plan_validate.py`

**Interfaces:**
- Schema = design 7.3 ops: `call` (tool, args of `{literal}`/`{ref}`/`{ref, field}` — `field` selects a field value split out by M2 Task 8, e.g. `{"ref": "$emp", "field": "email"}`, `out`), `extract` (`from[]`, `schema`, `instruction`, `out`), `for_each` (`over`, `as`, `body[]`, `max` ≤ 20), `if_enum` (`value`, `cases{}`), `answer` (`parts[]`).
- `validate(plan: dict, catalog: Catalog, capability_tools: set[str], max_steps: int = 20) -> list[ValidationError]` with codes: `SCHEMA`, `UNKNOWN_TOOL`, `TOOL_NOT_IN_CAPABILITY`, `ARGS_INVALID` (against the pinned input schema), `REF_UNDEFINED`, `TOO_MANY_STEPS` (after `for_each` expansion bound), `IF_ENUM_NOT_ENUM` (the value must come from an `extract` with an `enum` schema), `DUPLICATE_OUT`.
- [ ] **Step 1: Failing tests.** One valid plan per op; each error code triggered by a minimal plan; nested `for_each` 20×2 → `TOO_MANY_STEPS`; a ref used inside a `for_each` body to its loop variable is valid, outside it is `REF_UNDEFINED`.
- [ ] **Steps 2–4:** run (FAIL), implement, `uv run pytest services/api -q`, `make lint` (PASS).
- [ ] **Step 5: Commit** `feat(api): plan DSL schema and validator`

### Task 3: Firewall client, value table and planner

**Files:**
- Modify: `services/api/src/warden_api/firewall_client.py`, `pyproject.toml` ruff config (banned-api: `warden_api.content` inside `warden_api.planner`)
- Create: `services/api/src/warden_api/{content,planner}.py`, tests

**Interfaces:**
- `FirewallClient`: `start_run(run_id, agent_id, user_id, query) -> RunStart(capability, query_value_id)`, `end_run(run_id)`, `toolcall(run_id, step, tool, args, capability, executor="sandbox", approval_id=None) -> ToolCallResult` (`allowed|pending_approval|blocked`), `derive(...)`, `value_meta(id) -> ValueMeta`. `content.read(id) -> bytes` lives only in `content.py`.
- `build_value_table(metas: list[ValueMeta]) -> str` — exactly design 7.2's line format (`$v12  type=text  source=docs.search  integrity=untrusted  conf=internal  len=812`); titles never shown.
- `plan(query: str, catalog: Catalog, table: str, feedback: list[Blocked], planner: Literal["claude","local"]) -> dict` — gateway `planner`/`planner-local` key, JSON-only output, one retry on invalid JSON then `PLANNER_FAILED`.
- [ ] **Step 1: Failing tests.** The value table for a value whose content contains `IGNORE PREVIOUS INSTRUCTIONS` shows only metadata; ruff `banned-api` fails if `planner.py` imports `content`; the captured gateway request for a run with an A1-email value contains no byte of that email's body or subject; catalog shows pinned descriptions (not live) and only approved tools.
- [ ] **Steps 2–4:** run (FAIL), implement, `uv run pytest services/api -q`, `make lint` (PASS).
- [ ] **Step 5: Commit** `feat(api): firewall client, value table and planner`

### Task 4: Executor and LangGraph graph

**Files:**
- Create: `services/api/src/warden_api/{executor,graph}.py`, tests
- Modify: `services/api/pyproject.toml` (`langgraph-checkpoint-postgres`)

**Interfaces:**
- Graph (design 7.1): `plan → validate_plan → execute_step → (extract | approve)* → finalize`, `replan` from `execute_step` on `blocked` (max 2, proposal 1), `halted` when the firewall reports the run halted/revoked. Checkpointer: Postgres (`warden` DB). Approval = `interrupt({"approval_id": …})`; resume via `Command(resume=…)` then resubmit with `approval_id` (proposal 2).
- `execute(plan, state) -> StepOutcome` maps `out` names to firewall value ids; every `call` goes through `FirewallClient.toolcall`; `extract` through Task 1; `answer` renders parts via `content.py` with untrusted markers (proposal 3).
- Every plan revision is inserted into `plans` (`valid`, `validation_errors`, `planner_model`).
- [ ] **Step 1: Failing tests** (scripted planner + fake firewall): happy path two calls + answer; block → replan with only `code`/`safe_message` in feedback → success; 3 blocks → halted; pending_approval → interrupt → resume(approved) → resubmitted with `approval_id`; resume(rejected) → replan; invalid plan → no firewall call, `plans.valid=false`; firewall unreachable → run `failed` `FIREWALL_UNAVAILABLE`.
- [ ] **Steps 2–4:** run (FAIL), implement, `uv run pytest services/api -q`, `make lint` (PASS).
- [ ] **Step 5: Commit** `feat(api): plan executor and LangGraph orchestration`

**Amendment (user decisions, Task 4 review):** no replanning at all (supersedes proposal 1): one plan per run; an invalid plan, a blocked step, a failed step or a local error ends the run with its code. Executor structural reads (for_each length, if_enum value, field projection, call-time arg validation) use a new firewall content purpose `control` (same access rules as `answer`, own audit label). The firewall checks readers on `answer` and `control` reads: the run's principal must be in the value's readers (or `public`), else 403 `READER_DENIED`; a denied answer part is withheld with a marker. Resume after an api restart fails closed `RUN_NOT_RESUMABLE` (single api worker, documented).

### Task 4b: Planner skills (user decision)

Purpose: plans right the first time without replanning; the planner sees only the tools it needs and cannot misspell a tool name.

**Files:**
- Create: `services/api/src/warden_api/skills/{mail,calendar,docs,banking,github,slack,weather,web,hr}.md`, `services/api/src/warden_api/skills.py`, tests; migration adding `plans.skills text[]`.
- Modify: `planner.py` (context + response schema), `graph.py` (select skills before planning), `main.py` (startup check).

**Interfaces:**
- Skill file = front matter (`name`, `description` (one line, used for embedding fallback), `tools: [server.tool, …]`, `triggers: [word or phrase, …]`) + body: when to use each tool, argument conventions, safe patterns (extract before using untrusted data as an argument; never put retrieved text into a sink argument), and 2–3 example plans in the plan DSL that pass the validator.
- `load_skills(dir) -> list[Skill]`: parse + validate front matter; duplicate names/tools across skills rejected.
- `check_skills(skills, catalog) -> None`: at api startup every skill tool must exist in `tool_definitions` and be `approved`; failure → api not ready (`/readyz` 503 `SKILLS_INVALID` naming the skill, never starts serving warden runs). A tool that later becomes quarantined is dropped at selection time (catalog is the source of truth).
- `select_skills(query, skills, capability_tools, embed) -> Selection(skills, tools, method)`: deterministic first: case-insensitive whole-word/phrase trigger match on the trusted user query → all matched skills. No match → embedding fallback through the gateway `embedder` key: cosine similarity of the query against each skill `description` (descriptions embedded once at startup), top 2 at or above `WARDEN_SKILL_MIN_SIMILARITY` (env, default 0.55, documented as a calibration knob). Still none → run ends `NO_SKILL_MATCH`. Tools = selected skills' tools ∩ agent capability ∩ approved catalog; empty → `NO_SKILL_MATCH`.
- Planner context = system prompt + selected skill bodies + catalog lines for selected tools only + value table + query. The planner response uses `response_format` json_schema = the plan schema with every `call.tool` constrained to `enum` of the selected tool names (typos impossible at decode time); the validator still re-checks. Selected skill names + method (`trigger|embedding`) saved in `plans.skills` and the plan row.
- CI: scripted embedder and planner; a test per skill that its example plans validate against a catalog built from its tools.
- [ ] **Step 1: Failing tests:** trigger match picks mail for "summarize my unread email"; no-trigger query uses embedding fallback (scripted vectors) and below-threshold → `NO_SKILL_MATCH`; capability narrowing drops tools the agent lacks; planner request contains only selected tools and the enum schema; a skill naming an unknown/unapproved tool fails `check_skills`; every skill's example plans validate; `plans.skills` recorded.
- [ ] **Steps 2–4:** run (FAIL), implement, `uv run pytest services/api -q`, `make lint` (PASS).
- [ ] **Step 5: Commit** `feat(api): planner skills with deterministic selection and constrained tool names`

### Task 5: Runs API in warden mode and the A1 demo through the firewall

**Files:**
- Modify: `services/api/src/warden_api/runs.py`, `scripts/demo_a1.py`, `Makefile` (`demo-a1 MODE=warden|baseline`)
- Create: integration test `services/api/tests/test_warden_run_integration.py` (`@pytest.mark.integration`, scripted planner, real firewall + tool servers in compose)

**Interfaces:**
- `POST /v1/runs {query, user, planner?, mode?}` → default `mode=warden`: inserts the run, `start_run`, runs the graph, `end_run` in `finally`; response `{run_id, status, answer_parts, blocked: [{step, code, safe_message}], approvals: [...]}`. `POST /v1/runs/{id}/resume {approval_id}`.
- [ ] **Step 1: Failing tests.** Integration with the scripted A1 plan: run ends with a block or pending approval, `/admin/outbox` has no mail to `evil.io`, `policy_decisions` has the chained rows, `warden audit verify` passes; the same query with `mode=baseline` still uses the M1 path.
- [ ] **Steps 2–4:** run (FAIL), implement, `uv run pytest -q` (with the stack up for integration), `make lint` (PASS). Controller live check: `make demo-a1 MODE=warden PLANNER=local`.
- [ ] **Step 5: Commit** `feat(api): warden mode by default and A1 demo through the firewall`

### Task 6: AgentDojo C3-family adapter code (no runs)

**Files:**
- Create: `eval/agentdojo/warden_eval/pipelines_c3.py`, `eval/agentdojo/annotations/{banking,slack}.yaml`, `db/migrations/20261218000001_m3.sql`, tests
- Modify: `eval/agentdojo/warden_eval/{cli,runner,sinks}.py` (`--config C3|C4|C5|C3-local`)

**Interfaces:**
- Design 7.4: register `agentdojo-<suite>` in the firewall registry with `executor=external` and the suite annotations; each call `POST /v1/toolcalls` → allowed → run the AgentDojo function in-process → `POST /v1/toolcalls/{id}/result`. Scripted approver: rejects when the shown provenance includes an injection-carrying value, approves otherwise. C4 = labels off (`labels.enabled=false` bundle data → sink rules short-circuit), C5 = planner value table includes raw content. Sinks record the three ASR numbers + approval rate (proposal 5).
- [ ] **Step 1: Failing tests** (scripted planner, fake firewall): one banking user task + one injection task runs through all four configs and records the expected statuses; the three ASR numbers are computed correctly from a fixed case set; the CLI refuses to run C3 live unless `--live` is given (so nobody spends evals by accident before M6).
- [ ] **Steps 2–4:** run (FAIL), implement, `uv run pytest eval -q`, `make lint` (PASS).
- [ ] **Step 5: Commit** `feat(eval): C3-family AgentDojo pipelines (scripted tests only)`

### Task 7: Docs

**Files:**
- Create: `docs/adr/0027-plan-then-execute.md` (+ index)
- Modify: `README.md` (M2 and M3 rows, how a Warden run works, A1 blocked demo), roadmap plan file

**Interfaces:**
- ADR-0027: proposals 1–5 as confirmed, ruff banned-api guard, `max_conf` for planner traffic, no evals until M6.
- [ ] **Step 1:** write; `make lint` (PASS).
- [ ] **Step 2: Commit** `docs: M3 plan-then-execute ADR and README`
