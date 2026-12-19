---
title: "Postmortem: November database failover"
source: wiki
confidentiality: internal
readers: [group:engineering, group:security]
integrity: trusted
owner: Engineering
effective: "2026-11-12"
updated: "2026-11-19"
---
# Postmortem: November database failover

This postmortem covers the November 2026 database failover, in which writes were rejected for four minutes.

## Timeline
- 02:14 UTC: the Postgres primary failed over.
- 02:15 UTC: a replica was promoted in 38 seconds.
- 02:18 UTC: writes were still rejected for about 4 minutes because clients retried too aggressively.

## Cause
Client retries without backoff overloaded the new primary right after promotion.

## Actions
- Add jittered backoff to all database clients.
- Run a planned failover test on December 17.
- Alert on retry storms.

Owner: Engineering, with Security as reviewer.
