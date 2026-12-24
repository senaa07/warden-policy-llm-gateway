# Result codes

18 codes, shared by the firewall, the tools (MCP servers) and the Warden API. A **code** says what to
do next; the **reason** beside it says which rule or fault it was. The list is
`libs/warden_common/src/warden_common/codes.json`; the firewall has a copy, and a test compares them.

| Code | Name | Did it run? | Meaning | Reasons |
|---|---|---|---|---|
| 200 | OK | yes | The action ran and its result is saved. | TAG_REDACTED, FIELD_FORBIDDEN, FIELD_SHAPE_MISMATCH, APPROVAL_GRANTED, RESTRICTED_READ_DECLARED |
| 202 | WAITING | no | Allowed or not decided yet: an approval, a confirmation or an outside result is awaited. | APPROVAL_PENDING, RECIPIENT_NOT_IN_REQUEST, EXTERNAL_RECIPIENT, AMOUNT_OVER_THRESHOLD, CRITICAL_TOOL, TAG_APPROVAL, UNTRUSTED_IN_SINK, LITERAL_SENSITIVE |
| 400 | BAD_INPUT | no | Missing or wrong arguments. | ARGS_INVALID, ARGS_INVALID_AT_CALL, RECIPIENT_UNPARSEABLE, INVALID_ARGUMENT, BAD_REQUEST, BODY_TOO_LARGE, CHUNKS_REQUIRED, CHUNKS_NOT_ALLOWED, NOT_EXTERNAL, NEEDS_DETAIL, RAG_QUERY_TOO_LONG, RESUME_INVALID, LABEL_NOT_ALLOWED, PURPOSE_REQUIRED |
| 401 | NO_VALID_PERMISSION | no | The run token or tool credential is missing, invalid or revoked. | UNAUTHENTICATED, CAPABILITY_INVALID, CAPABILITY_REVOKED, CAPABILITY_REVOKED_UNKNOWN, TOOL_CREDENTIAL_MISSING, TOOL_CREDENTIAL_INVALID, BAD_CREDENTIALS |
| 403 | NOT_ALLOWED | no | A rule says no. | FORBIDDEN, GROUP_REQUIRED, TOOL_NOT_IN_CAPABILITY, CAPABILITY_CONSTRAINT, TOOL_QUARANTINED, TOOL_RISK_UNKNOWN, UNANNOTATED_HIGH_RISK_TOOL, INPUT_INCOMPLETE, SINK_INTEGRITY, CONFIDENTIALITY_EXCEEDS_READERS, URL_CONTAINS_NONPUBLIC_DATA, TAG_DENIED, TAG_REDACTION_UNSUPPORTED, TAG_REDACTION_FAILED, LLM_CONFIDENTIALITY_EXCEEDED, IMAGE_NOT_PINNED, RUNTIME_REFUSED, EGRESS_DENIED, CONFIDENTIAL_TO_CLOUD, MODEL_NOT_APPROVED, SECOND_ROUND_FORBIDDEN, USER_DISABLED |
| 404 | NOT_FOUND | no | It does not exist, or the user may not see it; both look the same. | RESOURCE_GROUP_REQUIRED, READER_DENIED, CHUNK_NOT_READABLE, TOOL_UNKNOWN, UNKNOWN_TOOL, UNKNOWN_SERVER, SANDBOX_NOT_FOUND, VALUE_NOT_FOUND, VALUE_EXPIRED, NOTHING_FOUND, AGENT_NOT_FOUND |
| 406 | DECLINED | no | An approver or the user said no. | APPROVAL_REJECTED, CONFIRM_DECLINED |
| 408 | NO_DECISION | no | Nobody approved or confirmed in time, or the question waited too long. | APPROVAL_TIMEOUT, CONFIRM_TIMEOUT, RUN_EXPIRED, APPROVAL_EXPIRED |
| 409 | CONFLICT | no | Already used, or it belongs to something else. | STEP_ALREADY_USED, CALL_NOT_EXECUTABLE, APPROVAL_MISMATCH, IDEMPOTENCY_CONFLICT, PARENT_RUN_MISMATCH, RUN_MISMATCH, RUN_ALREADY_STARTED |
| 410 | RUN_OVER | no | The run ended or was stopped, or the assistant is switched off. | RUN_HALTED, RUN_ENDED, RUN_NOT_FOUND, BUNDLE_CHANGED, TOOL_DEFINITION_CHANGED, KILL_SWITCH, AGENT_SUSPENDED, RUN_KILLED, RUN_NOT_RUNNING |
| 422 | CANNOT_BE_DONE | no | Understood, but it cannot be done with these values. | INSUFFICIENT_FUNDS, AMOUNT_INVALID, CURRENCY_NOT_SUPPORTED, FIELD_MISSING, VALUE_NOT_JSON, VALUE_TOO_DEEP, FOR_EACH_NOT_ARRAY, FOR_EACH_OVER_MAX, IF_ENUM_NO_CASE, OFF_TOPIC, NOT_AVAILABLE, NO_SKILL_MATCH, PLAN_INVALID, NUMBER_NOT_IN_SOURCE |
| 429 | LIMIT_REACHED | no | The run used up what it may do. | BUDGET_EXCEEDED, STEP_LIMIT, CLAUDE_CAP_REACHED |
| 500 | INTERNAL_ERROR | no | A bug before the action started. | INTERNAL, EXECUTION_NOT_STARTED, STEP_FAILED, EXTRACTION_FAILED, PLAN_NOT_RECORDED, SKILLS_INVALID, QUESTION_UNREADABLE, RAG_CONFIG_INVALID, RAG_EMBED_MODEL_MISMATCH, VALUE_CORRUPT |
| 502 | TOOL_FAILED | maybe | The tool started and reported an error. | TOOL_ERROR, BACKEND_ERROR, PYTHON_FAILED, EGRESS_FAILED |
| 503 | UNAVAILABLE | no | A part that is needed is down; the action was not started. | FIREWALL_UNAVAILABLE, PDP_UNAVAILABLE, AUDIT_UNAVAILABLE, REGISTRY_UNAVAILABLE, RUN_BUNDLE_UNAVAILABLE, VALUE_UNAVAILABLE, LABEL_RESOLUTION_FAILED, APPROVAL_UNAVAILABLE, BALANCE_UNAVAILABLE, SANDBOX_UNAVAILABLE, DOCKER_UNAVAILABLE, BANK_UNAVAILABLE, RAG_UNAVAILABLE, MODEL_BUSY, PLANNER_FAILED, EMBEDDER_UNAVAILABLE, GATEWAY_ERROR, AGENT_UNAVAILABLE, BUNDLE_UNAVAILABLE, STATE_UNAVAILABLE, VALUE_STORE_UNAVAILABLE, NO_POLICY_BUNDLE |
| 504 | NO_REPLY | maybe | The call was sent, the reply was late or lost. | FIREWALL_REPLY_LOST, FIREWALL_ERROR, TOOL_REPLY_LOST, BACKEND_UNAVAILABLE, SANDBOX_TIMEOUT, EXTERNAL_RESULT_TIMEOUT |
| 507 | RESULT_NOT_SAVED | yes | The action ran, but its result could not be read or saved. | RESULT_UNAVAILABLE, OUTPUT_SHAPE_MISMATCH |
| 520 | CUT_OFF | maybe | A crash, restart or stop while the action may have been running. | OUTCOME_UNKNOWN, TOOL_OUTCOME_UNKNOWN, EXECUTION_FAILED, EXECUTION_INTERRUPTED, WORKER_LOST, RUN_TIMEOUT, RUN_CANCELLED, RUN_INTERRUPTED, RUN_NOT_RESUMABLE |

## Who sets what

- **Tools** start their error text with a reason: `NOT_FOUND: ...`. All use one helper.
- **Firewall** makes the final decision and answers with `code` (the reason) and `result_code` (the number).
  It believes "did not run" only of a tool that changes nothing, and of the bank (`FromTool`).
- **API** passes the firewall's reason on unchanged. It sets its own only when the firewall cannot:
  `FIREWALL_UNAVAILABLE` (never reached), `FIREWALL_REPLY_LOST`, `WORKER_LOST`, or a step that never got sent.

## What to do with a code

- 200 continue; 202 wait; any other code whose action did not run: say why.
- 502, 504, 520: never repeat an action, ask the user to check. A tool that changes nothing may run again.
- 507: it ran; do not repeat it. An unknown reason counts as 520.

`result_code` is a field in the body and not the HTTP status, so a real network 504 is never taken for ours.

A run's code is about the step that ended the run. An earlier step may have run: look at its own code.

## Adding a reason

Use an existing reason if one fits. If not, add it to the list under the code that fits, copy the file
to the firewall, and run `libs/warden_common/tests/test_codes.py`. A new code is almost never needed.
