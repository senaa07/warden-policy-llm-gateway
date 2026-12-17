# ADR-0015: dbmate for SQL migrations shared by Go and Python

Status: Accepted

## Context
Go and Python services share one Postgres schema.

## Decision
Plain SQL migrations in `db/migrations`, applied by dbmate (pinned image `ghcr.io/amacneil/dbmate`) via `make migrate` (`scripts/migrate.sh`: lock, dump, apply), which `make up` runs first, and in CI. The compose `migrate` service only checks that nothing is pending.

## Consequences
- Language-neutral; no ORM-owned schema.
- Down migrations are hand-written and must be kept honest.
- Migrations are all-or-nothing and fail safe: one transaction each, a single runner, lock and statement timeouts, a dump before applying, never edited once merged, and tests run on a migration-built `warden_test` database, not the dev data. The rules and the steps are in [docs/runbooks/migrations.md](../runbooks/migrations.md).
