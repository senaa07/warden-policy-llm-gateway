# ADR-0003: OPA/Rego for policy

Status: Accepted

## Context
Authorization and information-flow decisions need to be declarative, testable, and logged.

## Decision
Policy is written in Rego and evaluated by OPA (embedded in the Go core, see ADR-010). Decision logs feed the audit trail.

## Consequences
- Industry standard with a mature test framework.
- Alternative: Cedar (strong typing, analyzable). Revisit if policies become mostly authorization-shaped.
