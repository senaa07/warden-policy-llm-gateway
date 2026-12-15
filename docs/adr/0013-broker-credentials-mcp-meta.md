# ADR-0013: Broker credentials via MCP `_meta` instead of tmpfs files

Status: Accepted

## Context
Tools need credentials, but sandboxes must not hold long-lived secrets on disk.

## Decision
The broker passes short-lived credentials to the tool in the MCP request `_meta` field.

## Consequences
- Nothing is written into the sandbox filesystem.
- Tool servers must read `_meta`; credentials exist only for the duration of a call.
