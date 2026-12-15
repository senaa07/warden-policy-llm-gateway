# ADR-0009: CI uses a scripted LLM; real-model evals are local only

Status: Accepted

## Context
CI cannot run 7-8B models, and Claude calls would spend the user's subscription.

## Decision
CI runs the custom suites against a scripted planner/extractor (fixture plans keyed by task id). Real-model evals run locally via `make eval`.

## Consequences
- Deterministic, free CI. No Claude or Ollama calls in workflows.
- Narrows spec 5.3's "CI uses the local planner"; model behavior regressions are only caught locally.
