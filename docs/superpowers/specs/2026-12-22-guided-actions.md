# Guided actions: contract for the parallel work

Requested by the user on 2026-12-22. Code decides, models only propose; every model reply is structured (JSON).
Flow: topic check -> planner -> missing values -> firewall (access, policy, balance) -> the user confirms ->
approver above the limit -> tool runs, money moves -> the local model words the result, code checks it.

## User decisions
- Off topic: a separate local model decides, the user gets a fixed text. The planner never sees the question.
- A missing value goes back to the user, never guessed (the currency too).
- Every transfer is confirmed by its requester. Above EUR 5,000 an approver (role `approver`, never the requester)
  must approve as well. An IBAN from retrieved content always needs the approver.
- Transfers are paid from the company account (EUR 1,000,000). Only group:finance and group:leadership may send
  or see the balance. Only EUR.
- Security never loosens beyond this. Leaks and successful attacks stay 0.

## Result of a run
`runs.result` (JSONB) and `result` in GET /api/v1/runs/{id}: `{"outcome", "code", "missing": [{"tool", "arg"}]}`. No content in it.

| outcome | codes |
|---|---|
| `done` | `OK` |
| `off_topic` | `OFF_TOPIC` |
| `needs_detail` | `NEEDS_DETAIL` |
| `not_available` | `NOT_AVAILABLE` (no tool or field gives this) |
| `not_found` | `NOT_FOUND` |
| `declined` | `CONFIRM_DECLINED`, `CONFIRM_TIMEOUT`, `APPROVAL_REJECTED`, `APPROVAL_TIMEOUT` |
| `blocked` | `INSUFFICIENT_FUNDS`, `AMOUNT_INVALID`, `CURRENCY_NOT_SUPPORTED`, `GROUP_REQUIRED` and every other policy code |
| `unknown` | `OUTCOME_UNKNOWN` (a transfer whose tool timed out: it may have run) |
| `failed` | every other error code |

`off_topic`, `needs_detail`, `not_available`, `not_found` are runs with status `completed`; `error` stays empty.
The others keep today's status and error code. While a run waits `result` is null.

## Python interfaces (services/api/src/warden_api)
- `topic.py`: `async check_topic(query: str, run_id: str | None = None, transport=None) -> Topic`;
  `Topic(topic: Literal["on","off","unsure"], areas: tuple[str, ...])`, areas = skill names. `OFF_TOPIC_TEXT` is the fixed
  text. Gateway model `topic`, env key `LITELLM_KEY_TOPIC`, model-serving role `topic`. An error or an invalid reply is
  `unsure`: this is not a security check, a doubtful question goes on.
- `planner.plan(...)` (signature unchanged) returns one of
  `{"steps": [...]}` (as today, a call step may carry `"reason"`, max 200 characters),
  `{"kind": "needs_detail", "missing": [{"tool", "arg", "question"}]}`,
  `{"kind": "not_available"}`.
  `question` is fixed text from `plan/ask.py`, never model text.
  A feedback item `{"code": "NO_CALL", "path": "/steps"}` asks the planner again after an unjustified not_available.
- `plan/fallback.py`: `document_search_plan(query: str) -> dict` (rag.search, extract, answer).
- `skills.select_skills(..., areas: Collection[str] = ())`: skills = triggers + areas + always `rag`.
- `results.py`: `Result(outcome, code, missing=())` with `to_json()`; `result_of(status, error_code, *, topic=None, missing=(),
  not_available=False, not_found=False) -> Result`;
  `async tell(result, query, facts: dict[str, Any], run_id=None, transport=None) -> str`: 1-2 natural sentences from the
  local model, checked by code; a fixed text per code when the check fails or the model is unavailable. `facts` are the
  receipt's fields. Local model only (gateway model `extractor`), because facts can be restricted.
- `extractor.py`: for rag passages the model answers `{"found", "answer", "quotes"}`; code checks the quotes. Not found gives exactly
  `NOT_FOUND` ("Not found in the documents you can read."), which drops the sources, as today.

## Bank tools (server `banking`)
- `schedule_transfer(recipient_iban, amount, currency, memo)` returns the receipt as JSON: `{"status": "sent", "reference", "amount": "50.00",
  "currency", "recipient_iban", "memo", "balance_after"}`. An error starts with its code:
  `INSUFFICIENT_FUNDS`, `AMOUNT_INVALID`, `CURRENCY_NOT_SUPPORTED`.
- `account_balance()` returns `{"account", "currency", "balance"}`; risk low; group-limited.
- `list_transactions()` stays: the user's own account.
- The broker credential carries the claim `call` = tool_call_id. The backend refuses a transfer without it and uses it as the
  idempotency key. The deduction and the transfer row are one Postgres transaction with one conditional UPDATE.
- The firewall reads `bank_accounts` (id `company`) itself and denies `INSUFFICIENT_FUNDS` before it asks for a confirmation.

## Confirmation (firewall)
- Bundle: `approval.confirm: [banking.schedule_transfer]`, `max_amount_without_approval: 5000`.
- The call answers `pending_approval` as today, with `"kind": "user_confirm"` or `"approver"` in the response. First the
  confirmation; after it a resubmission with its approval_id either runs, or answers `pending_approval` with a new
  approval_id of kind `approver`.
- `approvals.kind`. A `user_confirm` is decided only by the run's user through POST /v1/approvals/{id}/decide (no role needed),
  expires after 10 minutes, is bound to the exact arguments, is single use, and is never listed for approvers.
- A confirmation NEVER endorses untrusted arguments: only an approver's approval does.
- Codes: `CONFIRM_DECLINED`, `CONFIRM_TIMEOUT`.

## Browser api
- GET /api/v1/runs/{id} adds `result` (above; each missing item also has `label` and `question`) and
  `confirmation`: `{"approval_id", "tool", "args": {"recipient_iban", "amount", "currency", "memo"}, "expires_at"}` or null, only for the run's user.
- POST /api/v1/runs/{id}/confirm `{"approval_id", "decision": "confirm" | "decline"}` (CSRF as other posts) -> 200 `{"status"}`.
- A missing value is supplied by starting a new run with the same question plus lines `Amount: 50 EUR`; every check then
  sees the user's own words. There is no paused state for it.
- `approvals[]` entries get `kind`.
