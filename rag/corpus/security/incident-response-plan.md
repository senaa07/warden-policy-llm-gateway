---
title: "Incident response plan"
source: policy_repo
confidentiality: confidential
readers: [group:security, group:engineering, group:leadership]
integrity: trusted
owner: Security
effective: "2025-02-01"
updated: "2026-12-19"
---
# Incident response plan

This plan defines how Acme responds to security incidents, from severity levels to notification: who does what, how fast and who must be told. The Incident response runbook gives the first-hours checklist for the on-call engineer.

## Severity levels
Severity S1 to S4; S1 is the most serious.
- **S1:** confirmed loss or exposure of customer data, or a full outage of customer service.
- **S2:** a serious weakness being exploited, or a major feature down.
- **S3:** a contained problem with limited impact.
- **S4:** a minor event or a near miss.

## For an S1 incident
1. Page Security and the on-call lead.
2. Open a bridge call.
3. Notify Leadership within 30 minutes.
4. Preserve logs.

## Roles
- **Incident lead:** the on-call lead until Security names someone else.
- **Security lead:** decides containment and evidence handling.
- **Scribe:** writes the timeline.
- **Legal:** advises on notices and obligations.
- **Leadership contact:** the CEO or a delegate, informed within 30 minutes for S1.

## After the first hour
- Update the thread every 30 minutes for S1 and every hour for S2.
- Contain: rotate credentials, isolate hosts, block accounts.
- Decide with Legal whether personal data is affected.
- Start the postmortem within 5 business days.

## External notices
Customer or regulator notices go through Legal only.
- Customers are told within 48 hours of confirmation of a data breach.
- Nobody else sends a message to customers, regulators or the press.

## Examples
- A leaked API token found in a public repository: S2; rotate and review use.
- Customer data visible to another customer: S1; page everyone and call Legal.

## Reviews
Every S1 and S2 gets a postmortem reviewed by Security. Actions have owners and due dates. Security reports the open actions to Leadership every quarter.

## What to do when something goes wrong
- **Paging fails:** use the backup phone number list on the rota.
- **You are unsure about severity:** choose the higher level and lower it later.

## Related documents
Incident response runbook, Postmortem: November database failover, Phishing awareness.

Owner: Security, security@acme.test.
