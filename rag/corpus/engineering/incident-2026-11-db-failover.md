---
title: "Postmortem: November database failover"
source: wiki
confidentiality: internal
readers: [group:engineering, group:security]
integrity: trusted
owner: Engineering
effective: "2026-11-12"
updated: "2026-12-19"
---
# Postmortem: November database failover

This postmortem covers the November 2026 database failover, in which writes were rejected for four minutes. It describes what happened, why, how customers were affected, what worked and what Engineering changes. It is blameless: it looks at systems, not people.

## Summary
The Postgres primary failed over automatically. A replica took over within a minute, but writes were rejected for about 4 minutes afterwards because clients retried too aggressively. No data was lost. Severity: S2.

## Timeline
- 02:14 UTC: the Postgres primary failed over.
- 02:15 UTC: a replica was promoted in 38 seconds.
- 02:18 UTC: writes were still rejected for about 4 minutes because clients retried too aggressively.
- 02:19 UTC: the retry load fell and writes were accepted again.
- 02:30 UTC: on-call confirmed normal error rates and closed the incident.

## Cause
Client retries without backoff overloaded the new primary right after promotion. Every client retried immediately and repeatedly, so the new primary received many times its normal load while it was still warming its caches. The failover itself worked as designed.

## Impact
- Write requests to the API failed or timed out for about 4 minutes.
- Webhook events were retried and some were duplicated for up to 10 minutes (see the known issues in Support).
- About 3% of customers saw an error; no customer reported data loss.

## What went well
- Promotion of the replica was fast.
- On-call was paged within one minute and opened a thread in #infra.
- Logs were kept for the review.

## What went wrong
- Clients had no jitter in their retry delays.
- There was no alert for a retry storm; on-call found out from error rates.
- The failover had not been tested at production load.

## Actions
- Add jittered backoff to all database clients.
- Run a planned failover test on December 17.
- Alert on retry storms.
Each action has an owner in Engineering and a due date in the tracker. Security reviewed the report and found no security impact.

## Lessons
Automatic failover is only as good as the clients. Retrying is safe only with backoff and a limit.

## Related documents
Architecture overview, API gateway design, Incident response runbook, Backup and restore runbook.

Owner: Engineering, with Security as reviewer.
