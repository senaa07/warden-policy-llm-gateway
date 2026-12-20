---
title: "Backup and restore runbook"
source: wiki
confidentiality: internal
readers: [group:platform, group:security]
integrity: trusted
owner: Platform
effective: "2025-07-01"
updated: "2026-12-19"
---
# Backup and restore runbook

This runbook describes how Acme backs up its databases, how long backups are kept, how to restore one and how restore tests are recorded. It applies to the Postgres databases of the production platform.

## Backups
- Nightly snapshots.
- 35-day retention.
- A restore test every quarter.
- Snapshots are encrypted and stored in a different region of the EU.
- Write-ahead logs are archived continuously so that a database can be restored to a point in time within the retention window.

## Targets
- **Recovery point:** at most 5 minutes of data lost.
- **Recovery time:** a restore of the largest database is completed within 4 hours.

## To restore
1. Open a change request.
2. Pick the snapshot.
3. Restore to a scratch instance.
4. Verify the data.
5. Cut over.

Never restore directly over production. Owner: Platform, platform@acme.test.

## Details of each step
- **Change request:** names the database, the reason, the target time and the approver (an engineering manager).
- **Pick the snapshot:** the last snapshot before the problem started; use the logs for a point in time.
- **Scratch instance:** same size as production, in a separate network.
- **Verify:** row counts, checksums on key tables and a smoke test of the application against the scratch instance.
- **Cut over:** switch traffic in a maintenance window agreed with Support; keep the old database for 72 hours.

## Evidence
Every restore test is recorded with its date, snapshot and result in the platform log. A failed test is a P2 issue and must be fixed within one week.

## Example
A bad migration deletes a table at 14:05. Platform restores the 02:00 snapshot to a scratch instance, replays logs up to 14:04, verifies the table, and copies it back with a reviewed script; production is not overwritten.

## What to do when something goes wrong
- **The restore test fails:** open a P2 issue and tell the Platform lead; fix within a week and repeat the test.
- **A snapshot is missing:** page on-call and follow the Incident response runbook.
- **Data is needed from a deleted customer:** only with Legal's approval.

## Related documents
Architecture overview, Incident response runbook, Postmortem: November database failover.
