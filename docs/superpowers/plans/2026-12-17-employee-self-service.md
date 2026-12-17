# Employee Self-Service Tools Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Employees can see their own HR record (`hr.my_record`), find colleagues' work details (`directory.find_colleague`) and ask "what access do I have" in chat. Only HR and leadership may call `hr.lookup_employee`, and a policy rule denies everyone else before the call.

**Architecture:** The mock backend gains two routes: `/v1/hr/me`, whose subject comes from the credential `sub` like mail, and `/v1/directory/colleague`, which returns only work fields. The HR tool server gets `my_record`. A new `directory` tool server (same image, `tool-readonly`) serves `find_colleague`. The firewall adds the run user's enabled groups to the OPA input as `input.run.groups`. A bundle key `tool_groups` lists the groups allowed for each tool, and the Rego denies with `GROUP_REQUIRED:<tool>` when the user is in none of them. "My access" is a deterministic phrase check in the graph's `start` node. It runs after the firewall has started the run and before skill selection. It answers with one literal part, which `_answer_refs` already stores as a firewall value derived from the query (trusted, readers = the run user).

**Tech Stack:** Python 3.12 (uv, FastAPI, MCP `MCPServer`, asyncpg, LangGraph), Go (firewall pipeline, policy schema), Rego v1 (OPA), YAML annotations and bundle, Markdown skills.

**Spec:** `docs/superpowers/specs/2026-12-17-employee-self-service-design.md` (approved). Read it before every task.

## Global Constraints

- Branch `feature/m5-web-ui` (follow-up on the unmerged branch, per the spec). Local commits only, no push.
- Conventional commits, **no Co-Authored-By trailer**.
- Never read, print or write `.env` / `.env.local`. Never approve tools or models: **the user approves** new and changed tools on the admin Tools page. An agent never runs `make tools-approve`, `warden tools approve` or the UI approve action.
- Use make targets only for stack operations (`make up`, `make images`, `make tools-sync`, `make activate-policy`, `make test`, `make lint`, `make opa-test`, `make test-integration`, `make test-integration-py`). Python uses uv, JS uses npm.
- Few tests (user rule): extend the existing test files and add no new test files. Each Rego rule case is one row in an existing `*_cases` table. Update tests instead of adding parallel ones.
- `national_id` is `forbidden` in every annotation that can carry it (`hr.lookup_employee`, `hr.my_record`, `directory.find_colleague`). It is never stored by Warden or shown.
- Salary appears only on `hr.my_record`, readable by the record's own subject and HR (`readers: ["$user", "group:hr"]`). **User decision (overrides the spec's lookup salary label):** `hr.lookup_employee` never returns salary. The backend route leaves it out, and the annotation marks `salary` `forbidden` as defence in depth. So the lookup output's readers are exactly `group:hr` and `group:leadership`, and leadership sees the whole record.
- Field-level answers (per-field reads of governed child values) are out of scope (user decision).
- Leadership is `group:leadership` and HR is `group:hr`. There is no manager access and no correction or update of HR data (view only).
- "My access" lists only the caller's own roles, groups and readable document areas. It never names a group or document area the caller is not in or cannot read.
- Seed data is fictional (`acme.test` addresses, `+44 7700 900xxx` / `+49 151 5550 0xxx` style phones, made-up street addresses).
- `make lint` and `make test` pass before every commit. `make opa-test` passes for policy changes. `make test-integration` and `make test-integration-py` pass for Go pipeline and api DB changes.

## Review Focus

1. **Directory leak through a changed backend.** If the directory backend (attacker-controlled by design) returned `phone`, `home_address`, `salary` or `national_id`, none of them may reach Warden. `directory.yaml` marks all four `forbidden`, so the firewall strips them whatever the backend sends. Task 2 test: the annotation load test asserts the four fields are forbidden.
2. **Groups missing or wrong-typed in the policy input.** For a `tool_groups` tool, an input with no `run`, no `run.groups` or a non-list `groups` must deny, never allow. Task 3 Rego row `group_tool_groups_missing_denied`.
3. **A disabled group or a disabled user.** A user whose `group:hr` principal is disabled, or a disabled user, gets no groups, so lookup is denied. The firewall's `runGroups` SQL filters `disabled_at IS NULL` like `principalsOf`. Task 3: the Go integration env test asserts `input.run.groups` for the env user.
4. **A "my access" phrase inside a longer task.** "Send my groups' meeting notes to bob" must still plan normally, not get the access answer. `is_my_access` matches only queries of 12 words or fewer that contain a trigger phrase and no other request verb from `send, email, post, share, forward, transfer, create, schedule, comment` (a fixed set). Task 4 table assertions.
5. **Salary through the lookup.** If the lookup backend (untrusted) sent `salary` anyway, it must never reach Warden. The backend projection drops it, and `hr.yaml` marks the lookup's `salary` `forbidden`, so the firewall strips it whatever arrives. Tests: in Task 1, the backend lookup has no `salary` key. In Task 2, the annotation load test asserts that the lookup's `salary` is forbidden.

---

## File Structure

| File | Change |
|---|---|
| `tools/warden_tools/mock_backend/seed/hr.json` | 14 records, new fields |
| `tools/warden_tools/mock_backend/app.py` | `GET /v1/hr/me`, `GET /v1/directory/colleague` |
| `tools/warden_tools/servers/hr.py` | `my_record` tool; `lookup_employee` docstring lists new fields |
| `tools/warden_tools/servers/directory.py` | new: `find_colleague` |
| `tools/warden_tools/servers/common.py` | `SERVERS` gains `"directory"` |
| `tools/annotations/hr.yaml`, `tools/annotations/directory.yaml` | labels (new file for directory) |
| `docker-compose.yml` | `tools-directory` service |
| `services/api/src/warden_api/skills/hr.md`, `skills/directory.md` | skills (new file for directory) |
| `firewall/internal/pipeline/input.go`, `codes.go` | `input.run.groups`, `GROUP_REQUIRED` |
| `firewall/internal/policy/schema.go` | `tool_groups` validation |
| `policies/rego/toolcall.rego`, `policies/bundles/ops-assistant.yaml` | rule, bundle 1.10.0 |
| `services/api/src/warden_api/my_access.py` | new: phrase check + answer text |
| `services/api/src/warden_api/graph.py` | `start` short-circuits to `finalize` |
| `docs/runbooks/m5-web-ui-local-testing.md` | self-service checks |

Tests are extended in place: `tools/tests/test_backend.py`, `tools/tests/test_servers.py`, `firewall/internal/registry/hash_test.go`, `services/api/tests/test_skills.py`, `policies/tests/toolcall_test.rego`, `firewall/internal/policy/review_test.go`, `firewall/internal/pipeline/env_integration_test.go`, `services/api/tests/test_graph.py`, `services/api/tests/test_org_integration.py`.

---
### Task 1: Mock backend: 14 HR records, own-record and directory routes

**Files:**
- Modify: `tools/warden_tools/mock_backend/seed/hr.json`
- Modify: `tools/warden_tools/mock_backend/app.py` (the `# ---- hr ----` block at the end of `create_app`)
- Test: `tools/tests/test_backend.py` (extend `test_per_user_isolation_and_seeded_injection`)

**Interfaces:**
- Produces: `GET /v1/hr/me` (area `hr`, subject = credential `sub` = the user's email) returns the caller's full record or `404 NOT_FOUND`. `GET /v1/directory/colleague?name=<part>` (area `directory`) returns exactly `{name, title, department, email, work_phone}` of the first record whose name contains `name` (case-insensitive), or `404 NOT_FOUND`. `GET /v1/hr/employee` now returns the record **without `salary`** (every other key, including `national_id`, stays).
- Record shape (every one of the 14): `name, email, work_phone, phone, home_address, department, title, start_date (YYYY-MM-DD), emergency_contact (one string "Name (relation), phone"), salary (int), national_id`.

- [ ] **Step 1: Write the failing test.** Append to `test_per_user_isolation_and_seeded_injection`:

```python
    # own HR record: the subject comes from the credential, never from a parameter
    me = client.get("/v1/hr/me", headers=auth("hr")).json()
    assert me["email"] == PRIYA and me["salary"] == 87000
    assert {"home_address", "emergency_contact", "start_date", "title", "work_phone"} <= set(me)
    george = client.get("/v1/hr/me", headers=auth("hr", "george@acme.test")).json()
    assert george["email"] == "george@acme.test"
    assert client.get("/v1/hr/me", params={"email": "alice@acme.test"}, headers=auth("hr")).json()["email"] == PRIYA
    assert client.get("/v1/hr/me", headers=auth("hr", "nobody@acme.test")).status_code == 404
    assert client.get("/v1/hr/me", headers=auth("mail")).status_code == 401
    # directory: work fields only
    col = client.get("/v1/directory/colleague", params={"name": "priya"}, headers=auth("directory", "bob@acme.test")).json()
    assert set(col) == {"name", "title", "department", "email", "work_phone"}
    assert client.get("/v1/directory/colleague", params={"name": "zzz"}, headers=auth("directory")).status_code == 404
    # lookup: never salary (user decision)
    emp = client.get("/v1/hr/employee", params={"name": "priya"}, headers=auth("hr", "george@acme.test")).json()
    assert "salary" not in emp and emp["email"] == PRIYA
```

- [ ] **Step 2: Run it and confirm it fails.** Run `uv run pytest tools/tests/test_backend.py -k per_user -v`. It fails with a 404 on `/v1/hr/me`.

- [ ] **Step 3: Seed 14 records in `hr.json`** (same `{"employees": [...]}` shape, one record per `users.json` entry, in the same order). The existing name, email, phone, department, salary and national_id values of priya, alice and sec stay as they are, because other tests use them. Take each title from `users.json`. Departments: priya, evan and dana Finance. Alice, bob and lena Engineering. Farah and george HR. Hana Legal, ivan Sales, jade Support, maya Executive, sec Security, kofi Contractors. The other values (addresses, phones, start dates, emergency contacts, salaries, national ids) are fictional and must not repeat across users.

- [ ] **Step 4: Add the routes in `app.py`.** Add `hr_me(sub: str = user("hr")) -> dict[str, Any]`, which matches on `e["email"] == sub` and raises `not_found("employee")` when nothing matches. Add `directory_colleague(name: str, _: str = user("directory")) -> dict[str, Any]`, which projects the five work keys with the same matching rule as `hr_employee`. Change `hr_employee` to return `{k: v for k, v in e.items() if k != "salary"}`. Do not change `ACME_HOSTS`: both servers are `tool-readonly`, so they reach `mock-backend` directly.

- [ ] **Step 5: Run the test and confirm it passes.** In `test_servers.py`, update the hr block's `set(emp) ==` assertion to the 10 record keys (the 11 seed keys without `salary`). Then run `uv run pytest tools/tests -v`. Everything passes.

- [ ] **Step 6: Commit.**

```bash
git add tools/warden_tools/mock_backend tools/tests/test_backend.py tools/tests/test_servers.py
git commit -m "feat(tools): hr records for all demo users, own-record and directory routes, no salary on lookup"
```

### Task 2: Tool servers, annotations, compose and planner skills

**Files:**
- Modify: `tools/warden_tools/servers/hr.py`, `tools/warden_tools/servers/common.py:24`
- Create: `tools/warden_tools/servers/directory.py`, `tools/annotations/directory.yaml`, `services/api/src/warden_api/skills/directory.md`
- Modify: `tools/annotations/hr.yaml`, `docker-compose.yml` (after `tools-hr`), `services/api/src/warden_api/skills/hr.md`
- Test: `tools/tests/test_servers.py` (`EXPECTED`, the hr block in `test_per_user_data_and_passthrough`, `probes`), `firewall/internal/registry/hash_test.go` (`TestShippedAnnotationsLoad`), `services/api/tests/test_skills.py` (`test_trigger_matching`)

**Interfaces:**
- Consumes: Task 1 routes.
- Produces: registry tools `hr.my_record` (no arguments), `hr.lookup_employee` (`name`) and `directory.find_colleague` (`name`). Skills `hr` (tools `[hr.my_record, hr.lookup_employee]`) and `directory` (tools `[directory.find_colleague]`).

- [ ] **Step 1: Write the failing tests.**
  - `test_servers.py`: set `EXPECTED["hr"] = {"lookup_employee", "my_record"}` and add `"directory": {"find_colleague"}`. In the hr block, add a `my_record` call (`{}`, `meta("hr.my_record")`) and assert `json.loads(...)["email"] == PRIYA`. Add `"directory": ("find_colleague", {"name": "alice"})` to `probes`.
  - `hash_test.go` `want`: `"hr": {"lookup_employee", "my_record"}` and `"directory": {"find_colleague"}`. Add `"directory"` to the `tool-readonly` profile list. Add these assertions:

```go
	for _, f := range []string{"phone", "home_address", "salary", "national_id"} {
		if !anns["directory"].Tools["find_colleague"].Output.Fields[f].Forbidden {
			t.Errorf("directory %s must be forbidden", f)
		}
	}
	mr := anns["hr"].Tools["my_record"].Output
	if mr.Integrity != "trusted" || !slices.Equal(mr.Fields["salary"].Readers, []string{"$user", "group:hr"}) || !mr.Fields["national_id"].Forbidden {
		t.Errorf("my_record labels %+v", mr)
	}
	lk := anns["hr"].Tools["lookup_employee"].Output
	if !slices.Equal(lk.Readers, []string{"group:hr", "group:leadership"}) || !lk.Fields["salary"].Forbidden || !lk.Fields["national_id"].Forbidden {
		t.Errorf("lookup labels %+v", lk)
	}
```
  - `test_skills.py` `test_trigger_matching`: add

```python
    # test_self_service_triggers
    sel = await select_skills("what does HR have stored about me?", idx, ALL, ALL, None)
    assert [s.name for s in sel.skills] == ["hr"]
    sel = await select_skills("find Priya's work email in the directory", idx, ALL, ALL, None)
    assert [s.name for s in sel.skills] == ["directory"]
```

- [ ] **Step 2: Run the tests and confirm they fail.** Run `uv run pytest tools/tests/test_servers.py services/api/tests/test_skills.py -v` and `cd firewall && go test ./internal/registry/ -run TestShippedAnnotationsLoad`. They fail on unknown tools, servers and skills.

- [ ] **Step 3: Write the servers.**
  - `hr.py` gets `async def my_record(ctx: Context[Any, Any]) -> str` with the docstring "The current user's own HR record: name, work email, work phone, phone, home address, department, title, start date, emergency contact and salary." It calls `GET /v1/hr/me`. Update the `lookup_employee` docstring to "Look up one employee by (part of) their name (HR and leadership only): name, work email, work phone, phone, home address, department, title, start date and emergency contact." Salary is not in it (the description changes, so this definition goes back to `pending_review` at sync).
  - `directory.py` has `register(mcp, call)` with `async def find_colleague(name: str, ctx) -> str`, docstring "Find a colleague in the staff directory by (part of) their name: name, title, department, work email and work phone." It calls `GET /v1/directory/colleague`.
  - `common.py`: `SERVERS` ends `..., "hr", "directory")`.

- [ ] **Step 4: Write the annotations** (labels are exactly the spec's).
  - `hr.yaml`: update the header comment. `lookup_employee` stays `risk: low`, `integrity: untrusted`, `confidentiality: internal`, with `readers: ["group:hr", "group:leadership"]`. Fields: `salary: {forbidden: true}` (user decision: the lookup never carries salary). `phone`, `home_address` and `emergency_contact` are each `{confidentiality: confidential, tags: [pii]}`. `national_id: {forbidden: true}`. `name`, `email`, `work_phone`, `department`, `title` and `start_date` are `{confidentiality: internal}`.
  - `my_record` is `risk: low` with output `{integrity: trusted, confidentiality: confidential, readers: ["$user", "group:hr", "group:leadership"]}` and the same fields as the lookup, except `salary {confidentiality: restricted, readers: ["$user", "group:hr"], tags: [financial, hr]}`.
  - `directory.yaml`: `server: directory`, `url: http://tools-directory:8200/mcp`, `default_risk: high`, `image: warden-tools:m4`, `profile: tool-readonly`. `find_colleague` is `risk: low` with output `{integrity: untrusted, confidentiality: internal, readers: ["group:all-staff"]}`, and `phone`, `home_address`, `salary` and `national_id` are each `{forbidden: true}`.
  - `docker-compose.yml`: add `tools-directory: {<<: *tool-server, command: ["serve", "directory"]}` next to `tools-hr`.

- [ ] **Step 5: Write the skills** (strict front matter, 2–4 `json plan-example` blocks each, examples valid against the real catalog).
  - `hr.md`: description "Your own HR record (address, phone, emergency contact, salary), and HR or leadership lookups of an employee's record." Triggers: `[hr, "my record", "my hr record", "my details", "my address", "my home address", "my salary", "my emergency contact", "stored about me", employee record, payroll record]`. Body: `hr.my_record` (no args) answers questions about the user's own data; always use it for "me/my", never `lookup_employee` with the user's own name. `hr.lookup_employee` is only for HR and leadership (the firewall denies anyone else with `GROUP_REQUIRED`; plan it only when the request names another person). Answer a lookup with a `ref` to the whole result. The lookup has no salary: a request for another person's salary cannot be answered, so say so with a literal part and plan no call for it. Examples: "What address does HR have for me?" (`my_record` with a `ref` answer), and "Show Priya Raman's HR record" (lookup with a `ref` answer).
  - `directory.md`: description "Find a colleague's work contact details: title, department, work email and work phone." Triggers: `[colleague, colleagues, directory, "work email", "work phone", "who is", "contact details", department]`. Remove `colleague`, `directory`, `department`, `staff`, `employees` and `phone number` from `hr.md`, because a trigger may belong to one skill only. Body: work details only, and the answer uses `ref` / field parts. Examples: "What is Alice Whitfield's work email?" (extract `email`) and "Find Priya in the directory".

- [ ] **Step 6: Run the tests and confirm they pass.** Run `make test` and `make lint`. All pass.

- [ ] **Step 7: Commit.**

```bash
git add tools services/api/src/warden_api/skills services/api/tests/test_skills.py firewall/internal/registry/hash_test.go docker-compose.yml
git commit -m "feat(tools): hr.my_record and directory.find_colleague with labels and planner skills"
```

### Task 3: Policy: run groups in the OPA input, `tool_groups` rule, bundle 1.10.0

**Files:**
- Modify: `firewall/internal/pipeline/input.go` (`stageS5`, the `"run"` entry of `c.Input`), `firewall/internal/pipeline/codes.go` (`safeMessages`, `codePriority`)
- Modify: `firewall/internal/policy/schema.go` (`validateData`)
- Modify: `policies/rego/toolcall.rego` (new section `# ---------- group-limited tools ----------` after the capability section), `policies/bundles/ops-assistant.yaml`
- Test: `policies/tests/toolcall_test.rego` (`capability_cases` rows and one fixture), `firewall/internal/policy/review_test.go` (`compileValidatesSchema` `bad` rows), `firewall/internal/pipeline/env_integration_test.go` (assert on the decided input)

**Interfaces:**
- Produces: `input.run.groups`, a sorted `[]string` of the run user's enabled groups, one level, ids like `"group:hr"`. It never includes the user id or `"public"`. A missing or disabled user gives `[]`.
- Bundle data `tool_groups: {<tool>: [<group id>, ...]}`.
- Deny reason `GROUP_REQUIRED:<tool>` (code `GROUP_REQUIRED`).

- [ ] **Step 1: Write the failing Rego rows.** Add a fixture and three rows to `capability_cases`:

```rego
groups_bundle := object.union(bundle, {"tool_groups": {"hr.lookup_employee": ["group:hr", "group:leadership"]}})

hr_lookup_input(run) := object.union({
	"tool": {"name": "hr.lookup_employee", "risk": "low", "annotated": true, "sinks": []},
	"capability": {"tools": ["hr.lookup_employee"], "constraints": {}},
	"args": {"name": {"label": trusted, "literal": "priya", "planner_literal": true}},
	"recipients": {"external": false, "domains": [], "uncovered": []},
}, run)

	"group_tool_member_allowed": cb(hr_lookup_input({"run": {"groups": ["group:all-staff", "group:leadership"]}}), groups_bundle, {"effect": "allow", "reasons": []}),
	"group_tool_non_member_denied": cb(hr_lookup_input({"run": {"groups": ["group:all-staff", "group:finance"]}}), groups_bundle, {"deny": {"GROUP_REQUIRED:hr.lookup_employee"}}),
	"group_tool_groups_missing_denied": cb(hr_lookup_input({}), groups_bundle, {"deny": {"GROUP_REQUIRED:hr.lookup_employee"}}),
```

- [ ] **Step 2: Run them and confirm they fail.** Run `make opa-test`. The two deny rows fail.

- [ ] **Step 3: Write the Rego rule.**

```rego
deny contains sprintf("GROUP_REQUIRED:%s", [input.tool.name]) if {
	allowed := data.bundle.tool_groups[input.tool.name]
	not in_allowed_group(allowed)
}

in_allowed_group(allowed) if {
	some g in input.run.groups
	g in allowed
}
```

A missing or non-list `input.run.groups` leaves `in_allowed_group` undefined, so the call is denied (fail closed). A tool without a `tool_groups` entry is unaffected.

- [ ] **Step 4: Run it and confirm it passes.** Run `make opa-test`. All rows pass and coverage stays at or above 90%.

- [ ] **Step 5: Write the failing schema rows** in `review_test.go` `bad` (the repo bundle gains the key in Step 7, so the replacements apply):

```go
		"tool_groups not a map":     strings.Replace(base, "tool_groups:\n  hr.lookup_employee: [group:hr, group:leadership]", "tool_groups: [hr.lookup_employee]", 1),
		"tool_groups empty":         strings.Replace(base, "[group:hr, group:leadership]", "[]", 1),
		"tool_groups not a group":   strings.Replace(base, "[group:hr, group:leadership]", "[hr]", 1),
		"tool_groups unknown tool":  strings.Replace(base, "  hr.lookup_employee: [group:hr", "  hr.lookup_employe: [group:hr", 1),
```

- [ ] **Step 6: Validate `tool_groups` in `schema.go`.** In `validateData`, `tool_groups`, if present, must be a map. Each key must be a tool listed in `risk_tiers` (use `tierOf`). Each value must be a non-empty list of strings, and each string must start with `group:`. Error format: `add("tool_groups.%s: ...", tool)`.

- [ ] **Step 7: Update the bundle** `ops-assistant.yaml`: set `version: 1.10.0`, add `hr.lookup_employee`, `hr.my_record` and `directory.find_colleague` to `risk_tiers.low` (today `hr.lookup_employee` is in no tier, so no run's capability has it), and add:

```yaml
# Group-limited tools (user decision): only these groups may call the tool; anyone else is denied
# GROUP_REQUIRED before the call. The run user's enabled groups reach the policy as input.run.groups.
tool_groups:
  hr.lookup_employee: [group:hr, group:leadership]
```

- [ ] **Step 8: Put the groups in the input** (`input.go`). Add `func (p *Pipeline) runGroups(ctx context.Context, user string) ([]string, error)`. It uses the same SQL as `principalsOf` in `rag_result.go` (the user must exist with `disabled_at IS NULL`, and only enabled groups count). It runs on `p.DB.Pool`, returns only group ids sorted, and returns `[]string{}` (not nil) for none. In `stageS5`, call it before building `c.Input`. On error, `return deny(CodePDPUnavailable, err)`. Set `"run": {..., "groups": groups}`.
  - In `codes.go`, add `"GROUP_REQUIRED": "This tool is limited to certain groups (HR records: HR and leadership), and you are not a member."` and insert `"GROUP_REQUIRED"` into `codePriority` right after `"TOOL_NOT_IN_CAPABILITY"`.

- [ ] **Step 9: Pin the input in the Go integration env.** In the existing env test that inspects a decided call (where the env asserts on `e.input`/the decision input), assert that `run.groups` equals the env user's enabled groups from `group_members`. Assert `[]` when the user has none. Add no new test function.

- [ ] **Step 10: Run the tests and confirm they pass.** Run `make opa-test`, `make test`, `make test-integration` and `make lint`. All pass. The pipeline env renames the bundle's tools to its own server, so `tool_groups` (keyed `hr.lookup_employee`) never fires there. Check that `TestRepoBundleDecisions` still passes.

- [ ] **Step 11: Commit.**

```bash
git add firewall policies
git commit -m "feat(policy): group-limited tools; hr.lookup_employee for hr and leadership only, bundle 1.10.0"
```

### Task 4: "My access" answered by the api before planning

**Files:**
- Create: `services/api/src/warden_api/my_access.py`
- Modify: `services/api/src/warden_api/graph.py` (`Pool` protocol: add `fetch`; `start` node)
- Test: `services/api/tests/test_graph.py` (one new test), `services/api/tests/test_org_integration.py` (extend `test_org_seeded`)

**Interfaces:**
- Consumes: `rag_search.principals_of(conn, user_id) -> list[str]` and `web.sessions.parse_roles(raw) -> frozenset[str]`.
- Produces: `is_my_access(query: str) -> bool` and `async def my_access_text(db: Any, user_id: str) -> str` (db is an asyncpg pool or connection).

- [ ] **Step 1: Write the failing tests.**
  - `test_graph.py`:

```python
async def test_my_access_answers_without_planner(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake(db: Any, user: str) -> str:
        assert user == "u"
        return "Groups: All staff (group:all-staff)"

    monkeypatch.setattr("warden_api.graph.my_access_text", fake)
    g, deps, fw, pool, planner, _ = make([], [])
    out = await run_graph(g, deps, {**inputs(), "query": "Which groups am I in?"}, timeout=5)
    assert out["status"] == "completed" and out["answer"] == "Groups: All staff (group:all-staff)"
    assert not planner.seen and fw.calls == [] and fw.ended == 1
    assert pool.final()[1] == "completed"
```

  - Assertions for `is_my_access`, placed in the same test:

```python
    from warden_api.my_access import is_my_access
    assert all(is_my_access(q) for q in ["what access do I have?", "My groups", "which team am I in", "list my roles"])
    assert not any(is_my_access(q) for q in ["send my groups' notes to bob", "what is the weather", "summarize the access policy doc for my team and email it to dana"])
```

  - `test_org_integration.py` `test_org_seeded`: append the following, inside `async with conn.transaction():` with an explicit rollback at the end, for example by raising and catching a local sentinel exception:

```python
        for path, readers in (("finance/x.md", ["group:finance"]), ("hr/y.md", ["group:hr"])):
            await conn.execute(
                "INSERT INTO documents (id, source, uri, title, confidentiality, readers, integrity, sha256, path)"
                " VALUES ($1, 'wiki', $2, 't', 'internal', $3, 'trusted', '\\x00', $1)", path, f"rag://{path}", readers)
        text = await my_access_text(conn, "priya")
        assert "group:finance" in text and "group:all-staff" in text and "group:hr" not in text
        assert "finance" in text.split("Document areas")[1] and "hr" not in text.split("Document areas")[1]
        assert "group:all-staff" not in await my_access_text(conn, "kofi")
```

- [ ] **Step 2: Run them and confirm they fail.** Run `uv run pytest services/api/tests/test_graph.py -k my_access -v` and `make test-integration-py`. They fail with an ImportError.

- [ ] **Step 3: Write `my_access.py`.**
  - `TRIGGERS` (fixed, lowercase, whole-phrase regex with `\b`): `my access`, `my groups`, `my group`, `my role`, `my roles`, `what team am i in`, `which team am i in`, `which groups am i in`, `what groups am i in`, `what access do i have`.
  - `ACTION_WORDS = {"send", "email", "post", "share", "forward", "transfer", "create", "schedule", "comment"}`.
  - `is_my_access(q)` is true when some trigger matches `q.lower()`, the query has at most 12 words, and no whole word is in `ACTION_WORDS`.
  - `my_access_text`: groups come from `principals_of` (keep only ids starting with `group:`). Group names come from `SELECT id, name FROM principals WHERE id = ANY($1)`. Roles come from `parse_roles(attributes->'roles')`; when that is empty, show `employee`. Areas: `SELECT DISTINCT split_part(path, '/', 1) FROM documents WHERE deleted_at IS NULL AND path LIKE '%/%' AND readers && $1::text[] ORDER BY 1`, with `$1` = the full `principals_of` list. Exact layout (builder's call, fixed here):

```
Your access in Warden
Roles: employee
Groups: All staff (group:all-staff), Finance (group:finance)
Document areas you can read: allstaff, finance
```

  Use `none` for an empty line. Never print another user's or group's data.

- [ ] **Step 4: Wire it into `start`** (`graph.py`). Import `is_my_access` and `my_access_text`. After `deps.capabilities[...] = rs.capability`, if `is_my_access(s["query"])`, return the normal start dict with `"answer": [{"literal": await my_access_text(deps.pool, s["user_id"]), "from_retrieved_content": False}]`, `"status": "completed"` and `"route": "finalize"`. A DB error propagates to `_guard`, which fails the run as `INTERNAL_ERROR`. `finalize` then renders the literal, `_answer_refs` derives it from the query value (trusted, readers = the run user), and `end_run` runs as usual. Add `async def fetch(self, query: str, *args: Any) -> Any: ...` to the `Pool` protocol. Update the module docstring's flow line to say `start -(my access)-> finalize`.

- [ ] **Step 5: Run the tests and confirm they pass.** Run `make test`, `make test-integration-py` and `make lint`. All pass.

- [ ] **Step 6: Commit.**

```bash
git add services/api
git commit -m "feat(api): answer my access questions from warden's own records before planning"
```

### Task 5: Live check, runbook (stops for the user's tool approval)

**Files:**
- Modify: `docs/runbooks/m5-web-ui-local-testing.md` (new section "Employee self-service")

- [ ] **Step 1: Bring the stack up.** Run `make up`. This rebuilds mock-backend, the tool servers, firewall and api, starts `tools-directory` and activates bundle 1.10.0 through `make activate-policy`. Then run `make images` and `make tools-sync`. `./bin/warden --as sec tools list` must show `hr.my_record`, `directory.find_colleague` and `hr.lookup_employee` (description changed) as `pending_review`.
- [ ] **Step 2: STOP and ask the user** to approve these three definitions on the admin Tools page (log in as `lena` or `sec`). Do not approve them yourself, by any path. Wait for the user to confirm.
- [ ] **Step 3: Run the checks** with the `ask` helper from `docs/runbooks/m5-rag-local-testing.md` §3 (planner `local`; rerun a run that fails with a planning code). Never print or cat `.env`. Record the status, `error_code`, `blocked` and `answer_parts` (withheld or not) for each:
  - `ask priya "What does HR have stored about me?"` should complete, with the answer showing her address and salary 87000 and `national_id` as `<national_id/>`.
  - `ask priya "Show Alice Whitfield's HR record"` should be blocked with `GROUP_REQUIRED` before any tool call (no `hr.lookup_employee` tool_calls row with `status` executed).
  - `ask priya "Which groups am I in?"` should complete, listing `group:finance` and `group:all-staff`, and no `plans` row for the run.
  - `ask george "Show Priya Raman's HR record"` should complete, with the record shown (address, phone, title) and no salary anywhere.
  - `ask dana "Show Priya Raman's HR record"` should complete, with the record shown and no salary anywhere (leadership reads the whole lookup output).
  - `ask bob "What is Priya Raman's work email and phone?"` should complete through `directory.find_colleague`, with only work fields and no home phone or address.
- [ ] **Step 4: Write the runbook section.** It gives the six checks above as a table (user, query, expected decision). It also says that new or changed tools need `make tools-sync` and then approval by an admin on the Tools page, and that "my access" never calls a tool or a model. Assertions are statuses and codes, never answer wording.
- [ ] **Step 5: Run the final gates.** Run `make lint`, `make test`, `make opa-test`, `make test-integration` and `make test-integration-py`. All pass.
- [ ] **Step 6: Commit.**

```bash
git add docs/runbooks/m5-web-ui-local-testing.md
git commit -m "docs(runbook): employee self-service live checks"
```

## Decisions recorded (user, 2026-12-17)

1. `hr.lookup_employee` carries no salary (the backend drops it, and the annotation forbids it). Own salary is shown only by `hr.my_record`. There are no field-level answers.
2. The fictional `national_id` stays in the seed, so the firewall's `forbidden` stripping is exercised: Warden never stores it, and answers show `<national_id/>`.
