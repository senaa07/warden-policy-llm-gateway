# ADR-0010: Go trusted core with embedded OPA

Status: Accepted

## Context
The component that enforces policy must be small, fast, and separate from the LLM-facing code.

## Decision
The trusted core (firewall) is written in Go with OPA embedded as a library. The agent and LLM side is Python. This was a user decision.

## Consequences
- Strong separation: the enforcement point has no LLM dependencies.
- Two languages, one shared SQL schema (ADR-015) and a JWT service contract.
