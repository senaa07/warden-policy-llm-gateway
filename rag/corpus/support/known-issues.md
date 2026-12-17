---
title: "Known issues"
source: wiki
confidentiality: internal
readers: [group:support, group:engineering]
integrity: trusted
owner: Support
effective: "2026-06-01"
updated: "2026-12-10"
---
# Known issues

This page lists the current known product issues and their workarounds for Support and Engineering.

## Issues
- **CSV export** times out above 200k rows. Workaround: split the export by date.
- **Webhook retries** can duplicate events for up to 10 minutes after a failover. Customers should deduplicate by event id.

## Reporting
Add new issues in the support channel with a ticket reference.

Owner: Support, support@acme.test.
