# ADR-0023: model serving, metrics and approval

Status: Accepted

## Context
M0.5 serves open models through Ollama behind `model-serving`. Models must be benchmarked and approved before use, and the gateway must not be able to route to an unvetted model.

## Decision
- **Role-based routing.** The request `model` field is a role (`planner_local`, `extractor`, `embedder`, `judge`), never a tag. model-serving resolves it to the approved model whose roles contain it (lowest id if several, logged). A raw tag, an unknown role, or a role with no approved model gets 403 `MODEL_NOT_APPROVED` (`no approved model for role <role>`); a role whose only models are quarantined gets 403 `MODEL_QUARANTINED`. The chat endpoint refuses `embedder`; the embeddings endpoint refuses every other role. Refusals never reach Ollama. The gateway config names roles only (`openai/planner_local`, ...). Gating by tag was rejected: a model approved for one role would also serve another role it failed (llama3.1 is approved for planner_local but failed the extractor bar).
- **Approval is per role.** `approve --roles` approves a subset; approval needs every suite of that role to pass; partial runs (`--limit`) never pass.
- **Re-registering resets to candidate.** The registry id embeds the digest, so a new digest is a new model.
- **Quarantine.** On digest drift the in-memory block is applied first and is sticky; the DB write plus a `security_events` row are retried until they succeed. Restoring needs an explicit approve or an operator SQL update.
- **Metrics.** TTFT comes from the benchmark's streaming suite, not the serving path (serving is non-streaming in M0). Prometheus `model` label and span metadata carry the registry id; spans also carry `role`. No prompt or completion text is recorded.
- **Plan suite deferred.** `plan_agentdojo_subset` is skipped until M3, when the planner exists.
- **No extractor approved at M0.5.** Best result: llama3.1 at 0.885 exact match, below the 0.90 bar. The bar is kept. `MODEL_SERVING_REQUIRED_ROLES=embedder` for now; add `extractor` once one is approved (before M3). The gateway `extractor` route fails closed meanwhile.

## Consequences
- Swapping a model is a registry operation; the gateway needs no change.
- Benchmark caveat: datasets are synthetic and the extractor prompt was written alongside them, so results may be optimistic and are not a real-world accuracy claim.
- Through LiteLLM, the 403 appears as `UPSTREAM_ERROR` with the model-serving message text, not as the `MODEL_NOT_APPROVED` code (see ADR-0022); the smoke test asserts the message.
