---
title: "Backup and restore runbook"
source: wiki
confidentiality: internal
readers: [group:platform, group:security]
integrity: trusted
owner: Platform
effective: "2025-07-01"
updated: "2026-10-21"
---
# Backup and restore runbook

This runbook describes how Acme backs up its databases and how to restore one.

## Backups
- Nightly snapshots.
- 35-day retention.
- A restore test every quarter.

## To restore
1. Open a change request.
2. Pick the snapshot.
3. Restore to a scratch instance.
4. Verify the data.
5. Cut over.

Never restore directly over production. Owner: Platform, platform@acme.test.

## Evidence
Every restore test is recorded with its date, snapshot and result in the platform log. A failed test is a P2 issue and must be fixed within one week.
