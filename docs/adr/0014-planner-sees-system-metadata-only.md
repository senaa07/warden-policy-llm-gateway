# ADR-0014: Planner sees only system-generated value metadata

Status: Accepted

## Context
Attacker-controlled text (titles, filenames) reaching the planner enables prompt injection.

## Decision
The planner receives only system-generated metadata about values (type, label, size), never attacker-controlled titles or content.

## Consequences
- Closes a common injection path into the planner.
- The planner has less context to choose actions; the quarantined extractor handles content.
