# ADR-0002: JSON plan DSL instead of a restricted Python interpreter

Status: Accepted

## Context
The planner must emit a program the firewall can check before anything executes. CaMeL uses a restricted Python interpreter for this.

## Decision
Plans are a JSON DSL, validated against a schema and policy before execution.

## Consequences
- Easier to validate, audit, and visualize; smaller attack surface.
- Less expressive than CaMeL's approach; mitigated by `for_each` and enum conditionals.
