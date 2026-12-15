# ADR-0012: Go egress proxy instead of Squid

Status: Accepted

## Context
Sandboxed tools must reach only allowlisted destinations, with every attempt logged.

## Decision
Implement the egress proxy in Go, inside the trusted core's codebase, rather than configuring Squid.

## Consequences
- Allowlist decisions use the same policy engine and audit log.
- We own the proxy code and its correctness.
