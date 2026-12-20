---
title: "Ticket triage guide"
source: wiki
confidentiality: internal
readers: [group:support]
integrity: trusted
owner: Support
effective: "2025-05-01"
updated: "2026-12-19"
---
# Ticket triage guide

This guide explains how Support classifies customer tickets by priority and how fast to respond: the priority levels, response times, escalation and how to keep the customer informed.

## Priorities
- **P1:** outage or data risk; respond in 15 minutes.
- **P2:** major feature broken; respond in 2 hours.
- **P3:** questions; respond within one business day.

## How to choose the priority
- **P1:** the customer cannot use the product at all, or sees another customer's data, or data is lost.
- **P2:** an important feature does not work and there is no workaround.
- **P3:** a question, a how-to or a small problem with a workaround.
When unsure, choose the higher priority and lower it later.

## Escalation
Escalate P1 to the on-call engineer immediately.
- P1: page the on-call engineer and post in the incident channel.
- P2: send to Engineering with the details; they respond within the hour.
- P3: handle in Support; use Known issues and the Reply macro library.

## Handling
Set the priority when you open the ticket and change it if the impact turns out different. Tell the customer the next update time. Record every P1 in the incident channel for the post-incident review.

## Updates to the customer
- P1: every 30 minutes until resolved.
- P2: every 4 hours during working hours.
- P3: when there is news, and at least once every 2 business days.
Each update says what we know, what we do next and when the next update comes.

## Refunds and fraud
Refund requests follow the Refund escalation runbook. A ticket that suggests fraud goes to Security first.

## Closing a ticket
Close a ticket only when the customer confirms or after 5 business days without an answer. Add a short summary and tags for reporting.

## Examples
- "The whole site is down": P1; page on-call.
- "The CSV export fails": P2 or P3 depending on workaround; see Known issues.
- "How do I add a user?": P3.

## What to do when something goes wrong
- **You missed a response time:** reply now, apologise briefly and tell the team lead.
- **A P1 comes in outside office hours:** follow the on-call rota.

## Related documents
Known issues, Reply macro library, Refund escalation runbook.

Owner: Support, support@acme.test.
