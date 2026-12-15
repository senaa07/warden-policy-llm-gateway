# ADR-0004: Langfuse for runtime, LangSmith for evals

Status: Accepted

## Context
Runtime traces contain real prompts and tool data; evals use synthetic data.

## Decision
Langfuse (self-hosted) is the runtime trace store. LangSmith is used only for evals with synthetic data.

## Consequences
- Runtime data never leaves the machine.
- Two observability systems to run. Acceptable because it mirrors many real teams; a real company would consolidate.
