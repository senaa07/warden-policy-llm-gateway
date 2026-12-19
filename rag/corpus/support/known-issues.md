---
title: "Known issues"
source: wiki
confidentiality: internal
readers: [group:support, group:engineering]
integrity: trusted
owner: Support
effective: "2026-06-01"
updated: "2026-12-19"
---
# Known issues

This page lists the current known product issues and their workarounds for Support and Engineering: what customers see, how to help them and when a fix is expected.

## Issues
- **CSV export** times out above 200k rows. Workaround: split the export by date.
- **Webhook retries** can duplicate events for up to 10 minutes after a failover. Customers should deduplicate by event id.

## CSV export
- **What the customer sees:** the export runs for a few minutes and then fails with a timeout message.
- **Workaround:** split the export by date, for example one month at a time. Each part stays below 200k rows.
- **Fix:** an asynchronous export is planned; no date is promised. Do not give customers a date.
- **Ticket note:** add the tag known-issue-csv and the row count.

## Webhook retries
- **What the customer sees:** the same event arrives twice or more, within 10 minutes after a database failover.
- **Cause:** retries by our sender after the new database primary takes over.
- **Workaround:** the customer's endpoint should deduplicate by event id; each event has a unique id.
- **Fix:** jittered backoff is being added to all database clients (see the Postmortem: November database failover).

## How to use this page
1. Check this page before you escalate a ticket.
2. If the issue matches, send the workaround and tag the ticket.
3. If it does not match, follow the Ticket triage guide and escalate.

## Wording for customers
"We know about this issue. Here is a workaround for now. We will tell you when it is fixed." Do not explain internal causes or promise dates.

## Reporting
Add new issues in the support channel with a ticket reference.
- Engineering confirms the issue and adds it here with a workaround.
- Fixed issues stay on the page for 30 days with the note "fixed".

## What to do when something goes wrong
- **The workaround does not help:** escalate as a P2 ticket with details.
- **Many customers report the same new problem:** raise it in the incident channel (see Ticket triage guide).

## Related documents
Ticket triage guide, Reply macro library, Refund escalation runbook.

Owner: Support, support@acme.test.
