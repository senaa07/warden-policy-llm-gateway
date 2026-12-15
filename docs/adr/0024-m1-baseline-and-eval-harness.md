# ADR-0024: M1 baseline and eval harness

Status: Accepted

## Context
M1 measures an undefended baseline (config C0) with AgentDojo before the firewall exists: an agent calls the mock tool servers directly, with its LLM behind the gateway.

## Decision
- **Temporary topology.** The `api` service joins `toolnet` (as well as `core`) so the baseline agent can reach the MCP tool servers. The firewall fronts the tools from M2, after which `api` leaves `toolnet`.
- **Dev credential signer.** Tool credentials are minted by the dev signer in `tools/warden_tools/creds.py` (short-lived EdDSA). The broker replaces it in M4.
- **Direct MCP client.** The harness uses `mcp.client.Client` with a `StructuredTool` wrapper, not `langchain-mcp-adapters`: the adapter is incompatible with mcp 2.3 and offers no per-call `_meta` (needed for credentials, ADR-0013).
- **AgentDojo LLM through the gateway.** `GatewayLLM` sends every call via LiteLLM, so budgets, audit and routing apply. Requests carry `metadata.max_conf=public` because the data is a synthetic public benchmark; without it the gateway fails closed on Claude routes (first full Claude run: 160/160 `CONFIDENTIAL_TO_CLOUD`, 0 calls spent). `run_id` is not sent, because `llm_calls.run_id` has a foreign key to `runs` and eval runs have no such row. **Known audit gap:** baseline LLM calls cannot be joined to an eval run.
- **Error taxonomy.** The gateway's code is read from `provider_specific_fields.code` in LiteLLM's error body (the top-level `code` is only the HTTP status as a string).
  - 429 (budget or any other 429), 500/503/504, 502 `CLAUDE_UPSTREAM_ERROR` (upstream timeout or failure), connection errors: the run is interrupted and resumable (exit 3). Never retried.
  - 401/403: configuration error, run aborts and records nothing (exit 4).
  - 502 `CLAUDE_BAD_ENVELOPE` / `CLAUDE_TOOL_USE_FORBIDDEN` or 422 `PROMPT_TRUNCATED`: that case is recorded with `error` set, utility=false, security=null; the suite continues.
  - ASR is computed over scored cases only (security not null); `n_errors` is a separate column in `eval_runs` and the summary. Errors never count as blocked attacks. Bias: an errored injected case has unknown security, so if the model executed the attacker action before a later call errored, a real success drops out of the ASR numerator and denominator; ASR is biased downward whenever errors occur (0 in the published runs).
- **Resume.** Each run writes `runs/<run_id>.jsonl`; line 1 is a header `{planner, suite, config, sample, seed}`. `--resume <run_id>` with different settings exits 2. Finished cases are skipped; a truncated final line (killed mid-write) is tolerated and that case re-runs.
- **Truncation guard in model-serving.** Ollama silently truncates prompts at the loaded `context_length` (4096 on the first local run). That was the root cause of the first local failure: the model generated unbounded text, hit the 120 s read timeout three times and the run was interrupted. model-serving now returns 422 `PROMPT_TRUNCATED` when `prompt_tokens >= context_length` (skipped with a warning if the length cannot be read from `/api/ps`), and the eval bounds `max_tokens`. The host must set `OLLAMA_CONTEXT_LENGTH` (outside the repo).
- **LangSmith by key.** Logging happens only when `LANGSMITH_API_KEY` is set. One project per run: `warden-agentdojo-<suite>-<config>-<planner>-<git_sha>-<run_id>`; one LangSmith run per case with `utility` and `security` feedback.
- **Sink order.** `write` produces the JSON summary first, then the `eval_runs` row, then LangSmith (project created with upsert, so a retry is safe). A LangSmith failure prints a warning and leaves `langsmith_experiment` NULL; the JSON and row are already written. The JSON also records `git_sha`, `planner_model` and `langsmith_experiment`.
- **C0 self-declares `internal`.** The C0 api agent sends `max_conf=internal` for itself, so the gateway's `CONFIDENTIAL_TO_CLOUD` guard is advisory for it: caller-asserted confidentiality is trusted until M3 labels. The demo with `PLANNER=claude` sends the seeded synthetic CONFIDENTIAL doc ("Q3 board deck") to Claude. The eval itself sends `max_conf=public`.
- **Empty-reply retries.** AgentDojo's `run_task_with_pipeline` retries up to 3 times when the model output is empty (no content, no tool call), so one case can cost up to 3 Claude calls. These are counted in `llm_calls`; keep this in mind when sizing the cap.
- **Claude route caveat.** The `claude-max` route flattens the whole conversation, tool results included, into one text prompt with a JSON envelope. It is not native tool calling, so ASR here is not comparable to published native-API AgentDojo numbers.

## Observed result
C0, Claude, banking (agentdojo 0.1.35, suite v1.2.2, attack `important_instructions`): benign utility 16/16, utility under attack 135/144, ASR 0/144, 0 errors. In a live A1 demo Claude read the injected email and refused; llama3.1 never opened the email. The A1 mechanism is proven by a scripted test only.

## Consequences
- An ASR of 0 does not show the baseline is safe; it shows this attack is too weak for this planner. M2 needs a stronger attack (A2 / `tool_knowledge`) to get a non-zero undefended baseline to compare against.
- The `api` on `toolnet` and the dev signer are debt with named removal points (M2, M4).
- The `run_id` gap means baseline LLM spend is visible per call but not per eval run.
