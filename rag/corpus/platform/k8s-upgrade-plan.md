---
title: "Kubernetes upgrade plan"
source: wiki
confidentiality: internal
readers: [group:platform]
integrity: trusted
owner: Platform
effective: "2026-11-05"
updated: "2026-12-10"
---
# Kubernetes upgrade plan

This plan describes the schedule and rollback for the next Kubernetes upgrade.

## Schedule
- **Staging cluster:** December 18.
- **Production:** January 8.

## Rollback
Keep the previous node pool for 72 hours after each upgrade so workloads can move back.

## Owner
Lena owns the upgrade. Engineering is notified before each step.

Owner: Platform, platform@acme.test.

## Checks
Before production, run the smoke tests on staging for one full day, confirm the rollback steps with the on-call lead and announce the window in the engineering channel. Skip production if staging shows any failed workload.
