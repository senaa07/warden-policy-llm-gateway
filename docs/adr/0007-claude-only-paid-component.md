# ADR-0007: Claude is the only paid component

Status: Accepted (amended by ADR-016)

## Context
The project should cost nothing except the model calls it cannot avoid.

## Decision
Every other part must be open source, self-hosted, or on a free tier with no payment method. Claude is the single paid credential; no cloud resources.

## Consequences
- No LangSmith paid features (including its gateway), no cloud VMs or managed services; heavy benchmarks run locally.
- The full Claude evaluation matrix is scheduled around usage limits.
- ADR-016 replaces the dollar cap with a usage cap on the Max subscription.
