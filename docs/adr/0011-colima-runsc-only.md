# ADR-0011: Colima + runsc as the only container runtime

Status: Accepted

## Context
gVisor is needed (ADR-005) and Docker Desktop cannot register a custom runtime.

## Decision
The stack runs only in a Colima VM whose Docker daemon has the `runsc` runtime. `scripts/setup-colima.sh` sets it up; the Makefile and scripts pin `DOCKER_CONTEXT=colima`.

## Consequences
- Docker Desktop stays installed and untouched (only its CLIs are used).
- A Linux VM layer on macOS; see docs/runbooks/colima-runsc.md.
