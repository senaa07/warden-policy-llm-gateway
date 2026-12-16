# ADR-0026: extractor bar 0.88 and the quarantined extractor client

Status: Accepted

## Context
ADR-0023 kept the extractor exact-match bar at 0.90 and approved no extractor at M0.5. The best model, llama3.1:latest, measured 0.885 exact match, 1.000 schema-valid, p95 833 ms. M3 needs a local extractor for the plan-then-execute agent (spec §18, FR-05).

## Decision
- **Bar lowered to 0.88** (user decision), configurable through `MODEL_SERVING_EXTRACTOR_BAR` (default 0.88; a malformed value is an error). The schema-valid (>= 0.98) and p95 latency gates are unchanged. llama3.1 (0.885) passes; llama3.2 (0.760) still fails.
- **Reason.** The extractor output is schema-validated by the api and always stays an untrusted value, so an extraction error cannot grant authority; it can only produce a wrong (still untrusted) value. 0.90 vs 0.885 is within the noise of a synthetic benchmark whose prompt was written alongside the data (README "Model benchmark"). The cost of the lower bar is more wrong extractions, not a policy bypass.
- **Approval path.** `warden-models add-role <tag> extractor` (built for the classifier in M2) runs the stored-benchmark gate with the new bar, keeps the model's other roles, refuses when another approved model holds the role. New `--replace` takes the role over (retiring a model left without roles), like `approve --replace`.
- **Client.** `warden_api.extractor.extract` calls the gateway `extractor` key only (local, no tools, never Claude), asks for a JSON-schema `response_format`, validates with `jsonschema`, retries once, then raises `ExtractionFailed` (`EXTRACTION_FAILED`). Gateway/model errors, a refused content read (`LLM_CONFIDENTIALITY_EXCEEDED`) and Ollama being down fail closed with no fallback. The result is stored via `POST /v1/values/derive` (`producer_kind=extractor`); the firewall computes the label (the output stays untrusted).
- **Content reads.** `warden_api.content` is the only module that reads value content; the caller passes an explicit `purpose` (`extract` or `answer`).

## Consequences
- Model-serving `/readyz` requires the `extractor` role, so it reports not ready (and `make smoke` fails its model-srv and extractor checks) until the live step `uv run warden-models add-role llama3.1:latest extractor` has been run. The smoke check then asserts the local `extractor` route answers with schema-valid JSON.
- Run binding: `extract(run_id, ...)` reads each parent's metadata and refuses (`EXTRACTION_FAILED`, cause `PARENT_RUN_MISMATCH`) before any content read if a parent is not in `run_id`; it also passes `run_id` to `POST /v1/values/derive`, where the firewall rejects a parent set outside that run.
- Validation errors keep only the JSON path and keyword, never instance data (extractor output derives from untrusted content).
- `MODEL_SERVING_REQUIRED_ROLES` defaults to `extractor,embedder`, so model-serving reports not ready until `add-role llama3.1:latest extractor` has been run once.
