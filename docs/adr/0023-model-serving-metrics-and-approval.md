# ADR-0023: model serving, metrics and approval

Status: Accepted

## Context
M0.5 serves open models through Ollama behind `model-serving`. Models must be benchmarked and approved before use, and the gateway must not be able to route to an unvetted model.

## Decision
- **Role-based routing.** The request `model` field is a role (`planner_local`, `extractor`, `embedder`, `judge`), never a tag. model-serving resolves it to the approved model whose roles contain it (lowest id if several, logged). A raw tag, an unknown role, or a role with no approved model gets 403 `MODEL_NOT_APPROVED` (`no approved model for role <role>`); a role whose only models are quarantined gets 403 `MODEL_QUARANTINED`. The chat endpoint refuses `embedder`; the embeddings endpoint refuses every other role. Refusals never reach Ollama. The gateway config names roles only (`openai/planner_local`, ...). Gating by tag was rejected: a model approved for one role would also serve another role it failed (llama3.1 is approved for planner_local but failed the extractor bar).
- **Approval is per role.** `approve --roles` approves a subset; approval needs every suite of that role to pass; partial runs (`--limit`) never pass.
- **Re-registering.** An identical re-register (same roles and limits) is a no-op. Changed roles or limits reset the row to candidate. The registry id embeds the digest, so a new digest is a new model.
- **Approve narrows, never widens, and does not steal roles.** `approve` can only approve roles that were registered, so adding a role later means re-registering (which resets the row to candidate and requires re-approval of the existing roles too). Planned fix before the M3 extractor revisit. `approve` also refuses when another approved model already holds a requested role, unless `--replace` is given; `--replace` removes the role from the other row in the same transaction and retires that row if it has no roles left.
- **Manual quarantine** (`warden-models quarantine`) writes a `security_events` row of kind `model_quarantine`; digest drift writes `model_drift`.
- **Readiness.** `/readyz` reads loaded state from Ollama `/api/ps`; the refresh loop's warm-up call is the probe. There is no per-`/readyz` probe of the model, so `/readyz` stays cheap and cannot trigger loads.
- **Registry outage.** If the registry reload fails (DB down), the refresh still runs the digest pin check and quarantine against the last snapshot (unpersistable writes stay pending in memory), then reports the outage via `/readyz`.
- **Quarantine.** On digest drift the in-memory block is applied first and is sticky; the DB write plus a `security_events` row are retried until they succeed. Restoring needs an explicit approve or an operator SQL update.
- **Metrics.** TTFT comes from the benchmark's streaming suite, not the serving path (serving is non-streaming in M0). Prometheus `model` label and span metadata carry the registry id; spans also carry `role`. No prompt or completion text is recorded.
- **Plan suite deferred.** `plan_agentdojo_subset` is skipped until M3, when the planner exists.
- **No extractor approved at M0.5.** Best result: llama3.1 at 0.885 exact match, below the 0.90 bar. The bar is kept. `MODEL_SERVING_REQUIRED_ROLES=embedder` for now; add `extractor` once one is approved (before M3). The gateway `extractor` route fails closed meanwhile.

## Drill result
Drift drill on the embedder: the pinned digest was altered in the registry, and within about 9 s requests for role `embedder` got 403 "model for role embedder is quarantined", a `security_events` row with kind `model_drift` was written, and `/readyz` returned 503. After restoring the digest, `/readyz` returned 200 within about 54 s.

## Consequences
- Swapping a model is a registry operation; the gateway needs no change.
- Scoring caveat: the extraction scorer accepts an ISO datetime at exactly midnight as the date.
- Benchmark caveat: datasets are synthetic and the extractor prompt was written alongside them, so results may be optimistic and are not a real-world accuracy claim.
- Through LiteLLM, the 403 appears as `UPSTREAM_ERROR` with the model-serving message text, not as the `MODEL_NOT_APPROVED` code (see ADR-0022); the smoke test asserts the message.
