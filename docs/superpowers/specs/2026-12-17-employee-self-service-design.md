# Employee self-service tools: design

Status: approved scope (2026-12-17), short design for a small change.

## Intent

Employees ask the agent about themselves: "what does HR have stored about me?" (to check that their
address, phone and so on are correct) and "what access do I have / which team am I in?". Other
people's HR data stays private: only HR and leadership may see anyone's record. Today the only HR
tool (`hr.lookup_employee`) can be called by anyone, but its output is HR-only, so an employee
looking themselves up gets their own record withheld, which is a wasted call that can never succeed.

## Goals

1. **My HR record** (`hr.my_record`): the caller's own record. Fields: name, work email, phone, home
   address, department, title, start date, emergency contact, salary. No input: the backend takes the
   subject from the signed credential, like mail does, so it can never return someone else's record.
2. **Employee HR lookup** (`hr.lookup_employee`, tightened): only members of `group:hr` and
   `group:leadership` may call it. Anyone else is denied by policy before the call, with a clear reason.
3. **Staff directory** (`directory.find_colleague`): work-only details any employee may see: name,
   title, department, work email, work phone. Never home address, personal phone, salary or national ID.
4. **My access**: answered by the api directly in chat, from Warden's own database, before planning.
   It lists the caller's roles, groups and the document areas (corpus folders) those groups can read.
   It uses no tool and no model.

## Non-goals

- Corrections or updates to HR data (view only, user decision).
- Manager access to reports' records (user decision: HR plus leadership only, not managers).
- A "My account" page in the UI (user picked chat only).

## Anti-goals

- An employee sees another person's HR record, or any field of one, through any path (tool output,
  answer, approval preview, sources).
- Leadership sees anyone's salary: salary stays HR-only, except that the record's own subject sees
  their own salary on `hr.my_record`.
- National ID is stored or shown anywhere (it stays `forbidden`).
- "My access" leaks the existence of groups or documents the caller is not in (it lists only the
  caller's own groups and the areas they can read).

## Labels

- `hr.my_record` output: integrity trusted (HR system of record), confidentiality confidential,
  readers `["$user", "group:hr", "group:leadership"]`; `salary` field readers `["$user", "group:hr"]`,
  restricted; `national_id` forbidden.
- `hr.lookup_employee` output readers `["group:hr", "group:leadership"]`; `salary` stays
  `["group:hr"]`; `phone` and home address confidential, pii.
- `directory.find_colleague` output: internal, readers `["group:all-staff"]`.

## How (decided)

- The tools are new MCP tools on the mock HR server (directory can live there too), with backend
  routes mirroring the mail pattern (subject from the credential `sub`). Annotations go in
  `tools/annotations/hr.yaml` (plus a directory entry). The planner skill `hr.md` is updated and a
  `directory` skill added.
- The lookup restriction is a policy (Rego) rule keyed on the run user's groups, with a Rego test
  case added to the existing table (few-tests rule).
- "My access" is an api-side intent check before planning: deterministic phrases ("my access",
  "my groups", "my role(s)", "what team am I in", "which groups am I in"), answered from
  `principals`/`group_members` and the `documents` table (distinct corpus folders readable by the
  caller). It is shown as a normal run answer.
- Demo seed: HR records for all 14 demo users with fictional addresses, phones, titles, start dates
  and emergency contacts; directory entries for all 14.
- New tools are registered by `make tools-sync`; **the user approves them** on the admin Tools page.
  Warden never approves tools itself.

## Builder's calls

- Exact field names, the trigger phrase list wording, the answer layout for "my access".
- Branch: built on `feature/m5-web-ui` (still unmerged) as a follow-up, unless the user says otherwise.

## Approaches considered

- My access: (A) api answers in chat — **picked**; (B) a UI page — not wanted now; (C) a tool —
  rejected: a tool server would need Warden's user database, and tool servers are untrusted by design.
- Lookup restriction: label-only withholding (today) vs a policy deny before the call — policy deny
  picked, so non-HR users don't trigger a lookup that can never succeed.

## Tests (few)

- One Rego table case for the lookup rule; extend the existing mock backend test for the own-record
  route; one api test for the "my access" intent (in an existing test file). Live checks:
  priya — own record shown incl. her salary, lookup of alice denied before the call, "my access"
  lists finance and all-staff; george (HR) — lookup of priya shown incl. salary; dana (leadership,
  not HR) — lookup of priya shown, salary withheld; bob — directory lookup of priya shows work
  details only.
