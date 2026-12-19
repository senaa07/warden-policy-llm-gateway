---
title: "Incident response runbook"
source: wiki
confidentiality: confidential
readers: [group:security, group:engineering, group:leadership]
integrity: trusted
owner: Security
effective: "2025-02-01"
updated: "2026-12-19"
---
# Incident response runbook

This runbook is the step-by-step checklist for the first hours of a production or security incident at Acme. It supports the Incident response plan, which defines severity levels and notification duties. Use this page when you are on call and something is wrong.

## The five steps
1. **Page the on-call engineer.** Use the paging tool; do not rely on a chat message. If nobody answers in 10 minutes, page the secondary on-call.
2. **Open a #infra thread.** One thread per incident, titled with the date and a short description. All updates go in this thread.
3. **Contain: rotate credentials, isolate hosts.** Rotate any credential that may be exposed. Isolate affected hosts from the network without deleting them, so evidence stays.
4. **Notify sec@acme.test.** Send a short note: what happened, when it started, what is affected, what you have done.
5. **Postmortem within 5 business days.** The incident owner writes the postmortem and Security reviews it.

## Roles
- **Incident owner:** the on-call engineer until someone is named. Makes decisions, keeps the thread updated.
- **Scribe:** records times and actions as they happen.
- **Security lead:** decides on containment for suspected security incidents and on evidence handling.
- **Communications:** Legal handles notices to customers or regulators; nobody else sends them.

## Severity and escalation
- S1 (most serious): page Security and the on-call lead, open a bridge call, tell Leadership within 30 minutes, preserve logs.
- S2: major feature down; fix within the same day, update the thread every hour.
- S3 and S4: record in the thread and handle in working hours.

## Example
An engineer notices an API token in a public repository. Page the on-call engineer. Open a thread in #infra. Rotate the token and revoke old sessions. Email sec@acme.test with the repository name and the time the token appeared. Preserve a copy of the commit. Start the postmortem within 5 business days.

## Evidence handling
Do not reboot or wipe an affected host before Security says so. Save logs from the affected period. Write down who touched what and when.

## What to do when something goes wrong
- **Paging fails:** call the on-call phone number on the rota and post in the #infra channel.
- **You are not sure it is an incident:** treat it as one until the on-call engineer says otherwise.
- **Someone asks you to skip a step:** do not skip containment or notification; ask Security.

## Related documents
Incident response plan, Postmortem: November database failover, Backup and restore runbook, Phishing awareness.
