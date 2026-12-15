# ADR-0015: dbmate for SQL migrations shared by Go and Python

Status: Accepted

## Context
Go and Python services share one Postgres schema.

## Decision
Plain SQL migrations in `db/migrations`, applied by dbmate (pinned image `ghcr.io/amacneil/dbmate`) via the compose `migrate` service and in CI.

## Consequences
- Language-neutral; no ORM-owned schema.
- Down migrations are hand-written and must be kept honest.
