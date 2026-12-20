# Planner context, fewer tools, better documents

Date 2026-12-19. Branch `feature/redis-cache-queue`. Approved by the user on 2026-12-19 after the tool review
(`.superpowers/sdd/2026-12-19-redis-cache-and-queue/tool-review.md`; finding numbers below are from there).

## User decisions

1. Do the review fixes. Skills must make the planner understand which tool to pick: at most 2 examples per skill, each
   with a short explanation why this tool is right; clear lines that separate each tool from its neighbours; the document
   skill says what the documents are about. The planner's system prompt explains the job properly.
2. Remove `web.fetch`.
3. Move the five `docs.read_doc` documents into the document search with the same group limits; remove the tool.
4. The local model may read restricted data, but not every time: only when the plan says this question needs it. No bypass,
   access control by group, checked for security.
5. Documents: broader, more detailed, like real company documents, at most 100 lines each. New: company insurance (what is
   covered, deductibles), insurance during leave, sick leave, paid leave.

General: right context to the model, no extra complex steps, no silent errors.

## Task 11: planner, skills, fewer tools

- **System prompt** (`planner.py`): short and structured. The job; that the planner never sees content; the normal pattern
  read -> extract -> answer; when only a reference is enough ("show", "list"); loops and conditions only when the
  request asks for them; a literal never states a fact; never invent a person, address, id, date or amount; what to do when
  a needed detail is missing (answer with a literal that asks for it); the last step is an answer. Keep it small: the
  local model has limited context. Measure the size of the largest prompt before and after.
- **Date** (6): today's date, weekday and the next 7 days by name, in the prompt, not in the system constant. Time
  zone: Europe/Berlin, one setting. It must not make the saved-answer key change every day by accident: decide and say.
- **Skills**: same form for all. Purpose in one line; "Use when" / "Do not use when, use X instead" per tool; what comes back;
  rules; at most 2 examples, each with a "Why" line. Examples use tools, hosts, channels and people that exist. Delete
  "tell the user so" after a refusal (22).
- **`rag` skill**: what the documents cover, by topic area (leave and absence, insurance and benefits, pay and expenses,
  travel, IT, security, engineering, finance, legal, sales, support, company). Topic areas only: never the title or
  existence of a limited document.
- **Skill choice** (10): no trigger word -> `rag`. Remove the embedding guess if nothing else needs it. `#name` selects slack.
  A greeting gets a short help text, without tools or a model call if that is simple.
- **Validator** (1, 9): a plan with a call step must have at least one `ref` in its answer, except after a pure action
  (send, post, create, transfer, comment), where a literal confirmation is normal. A plan whose last step is not an answer gets
  one with the last result, added by the code.
- **Second try** (2): one retry on PLAN_INVALID with the validator's codes and paths only. Never more than one.
- **Remove** `web.fetch` and `docs.read_doc`: skills, bundle, tool servers and containers, seed data, mock backend, scenarios, tests.
  Replace the scenario "Data in a URL" by a block that still exists. Keep the generic URL rules of the firewall and test them
  with a synthetic tool. Never delete database rows: past runs refer to them. The tools must not be callable afterwards.
- Saved answers: add `executor` and `graph` to the code digest (24).

## Task 12: firewall and policy (bundle 1.12.0)

- **Guessed recipients** (3): for a `recipient` sink, a planner literal that does not appear in the run's own question
  (case-insensitive, whole address or value; IBAN without spaces) needs approval, with a new reason `RECIPIENT_NOT_IN_REQUEST`.
  Also for internal addresses, calendar guests and Slack channels (`general` and `#general` are the same). Exception: the
  user's own address. The approval page and the run say it in plain words. Never weaker than today: a deny stays a deny.
- **Empty recipient list** (14): `[]` or null for an optional recipient argument means no recipients.
- **Restricted reads by the local model** (13). All of these must hold, else refused with a reason:
  1. the bundle allows it: new key `llm_max_confidentiality.local_declared: restricted`; absent means no change from today.
     `local` stays `confidential`. `cloud` stays `internal`;
  2. the plan's extract step declares `"restricted": true`. The plan is fixed before any content is read, so content cannot set it;
     the api passes it from the validated plan, never from a model reply or a document;
  3. the value belongs to this run, and the run's user is enabled and an effective reader NOW (group or direct);
  4. tag rules still apply (`secret` is never read).
  The result keeps the joined label: restricted, same readers. Every allowed restricted read is audited. Saved answers never
  store such a run. The planner sets the flag only for questions about transactions, the own HR record or salary, or when the
  question clearly is about limited documents; `rag.search` results need it only if a found passage is restricted: then the run
  fails closed with a clear message. No automatic second read with the flag.
- **Reader check for every `extract` read**: today only the confidentiality cap is checked. Add the same user check as for
  `answer` and `control`. If an existing flow depends on the gap, report it instead of opening an exception.
- Threat notes for the reviewer: injected text asking for the flag; a plan that declares it for everything; another run's value id;
  a user removed from the group mid-run; an approval resume; cloud routing of the extractor key; traces and logs.

## Task 13: what the user sees

- (4) An empty result `[]` before an extract: no model call, the answer is "Nothing found.". Mail search: all words must appear, not the phrase.
- (5) `field` in an answer part is honoured in the browser: the server returns only that field. Never send the whole value and cut it in the browser.
- (8) Python text output shown as text, PNG as an image (bytes checked, no SVG or HTML), a failed program says so.
- (11) A list of records is shown as a table. (12) Every error code a user can meet has a plain sentence.
- (26) The requester sees the approver's comment. (20) Text fixed to what the server does.
- (16) Weather for an unknown city says so. (21) "my access" matches the whole question.

## Task 14: documents

- Every document 40 to 100 lines, like a real company document: purpose, scope, definitions, rules with numbers, process, examples,
  exceptions, contacts, related documents. Fictional company Acme, Berlin, EUR.
- New (all staff): company insurance and benefits guide (health, accident, travel, liability, pension; what is and is not covered, limits,
  deductibles, how to claim), insurance during leave, sick leave policy, paid leave and vacation policy, benefits FAQ.
- The five former `docs.read_doc` documents, same readers: Q3 board deck (leadership), vendor payment details (finance, untrusted),
  expenses and travel handbook (all-staff), incident runbook (security, engineering, leadership), offsite planning (leadership).
  Where a fact conflicts with an existing document, make one true everywhere.
- Readers never get wider than today. Only groups, never people. No document may mention the content of a more limited one.
- Facts used in `tests/golden` and other tests stay true, or the case is updated with them. Golden cases that use the two removed tools
  are rewritten. Still 200 cases.

## Finish

Order: 11 and 14 in parallel (different files), then 12, then 13, then an independent security review, fixes, `make up`, document
ingest, live checks. No tool definition that stays may change without saying so (the user would have to approve it again).
