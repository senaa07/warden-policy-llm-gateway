# ADR-0005: gVisor over Firecracker for v1

Status: Accepted

## Context
Tool servers run untrusted code and need a sandbox boundary stronger than plain containers.

## Decision
Use gVisor (`runsc`) as the container runtime for sandboxes.

## Consequences
- Works with Docker and k8s RuntimeClass; process-like start times.
- Firecracker gives stronger isolation but needs KVM; it is P2 for critical tools.
