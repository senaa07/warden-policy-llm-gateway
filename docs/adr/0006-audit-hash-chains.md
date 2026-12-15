# ADR-0006: Write-ahead audit, per-run hash chains, daily Merkle anchor

Status: Accepted

## Context
The decision log must be tamper-evident without serializing every writer.

## Decision
Write the audit record ahead of the action, chain hashes per run, and anchor a daily Merkle root.

## Consequences
- No global lock, yet tampering is detectable.
- Verification must walk chains per run and the daily anchors.
