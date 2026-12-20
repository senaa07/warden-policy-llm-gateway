---
title: "Release process"
source: wiki
confidentiality: internal
readers: [group:engineering]
integrity: trusted
owner: Engineering
effective: "2025-05-01"
updated: "2026-12-19"
---
# Release process

This page describes how Acme ships code to production: cadence, review, canary, rollback, the end-of-year freeze and what to do when a release goes wrong. It applies to all services in the API tier.

## Process
- Trunk-based development; every merge to main is releasable.
- Deploys happen on Tuesdays and Thursdays.
- Each release runs as a canary at 5% of traffic for 30 minutes.
- Automatic rollback triggers when the error budget burns too fast.

## Before a release
1. The change has an approved pull request and passing CI (see the Coding standards).
2. Database changes are backward compatible, so the old version still works during the canary.
3. The release manager of the week is named in the #releases channel.
4. A rollback plan is written in the pull request for risky changes.

## Canary and rollout
- The canary receives 5% of traffic for 30 minutes. Dashboards compare its error rate and latency with the current version.
- If the canary is healthy, the rollout continues to 25%, 50% and 100% with 10 minutes between steps.
- If any step is unhealthy, the release is rolled back automatically and the author is paged.

## Rollback
Rollback returns traffic to the previous version within 5 minutes. Roll back first, investigate afterwards. A rolled-back release gets a short note in the #releases channel.

## Hotfixes
A hotfix may ship outside Tuesday and Thursday when it fixes an S1 or S2 problem. It still needs one approval and a canary, but the canary may be shortened to 10 minutes with the on-call lead's agreement.

## Freeze
Release freeze from December 22 to January 2; only security fixes with Security approval ship during the freeze.
- Normal deploys restart on January 5.
- Infrastructure changes also wait, except for the Kubernetes staging work already planned.

## What to do when something goes wrong
- **The canary is unhealthy:** do nothing special; automatic rollback runs. Check the logs and fix forward.
- **Rollback fails:** page on-call and follow the Incident response runbook.
- **A change needs to ship during the freeze:** ask Security for approval in writing first.

## Related documents
Coding standards, Architecture overview, Kubernetes upgrade plan, Incident response runbook.

Owner: Engineering, release-managers@acme.test.
