---
title: "Kubernetes upgrade plan"
source: wiki
confidentiality: internal
readers: [group:platform]
integrity: trusted
owner: Platform
effective: "2026-11-05"
updated: "2026-12-19"
---
# Kubernetes upgrade plan

This plan describes the schedule, steps, checks and rollback for the next Kubernetes upgrade of the shared cluster that runs Acme's services. It is for the Platform team.

## Schedule
- **Staging cluster:** December 18.
- **Production:** January 8.
The production date is after the release freeze (December 22 to January 2), so no normal deploys compete with the upgrade.

## Steps for each cluster
1. Check that the new version is supported by the workloads and the ingress.
2. Take a backup of cluster configuration and confirm the latest database snapshot.
3. Add a new node pool on the new version.
4. Cordon and drain the old nodes in small batches, watching error rates.
5. Run the smoke tests.
6. Keep the old node pool until the rollback window ends.

## Rollback
Keep the previous node pool for 72 hours after each upgrade so workloads can move back.
- To roll back, uncordon the old pool and drain the new one.
- Roll back at once if the error rate rises above normal for 10 minutes.
- After 72 hours with no problems, the old pool is removed.

## Owner
Lena owns the upgrade. Engineering is notified before each step.

## Checks
Before production, run the smoke tests on staging for one full day, confirm the rollback steps with the on-call lead and announce the window in the engineering channel. Skip production if staging shows any failed workload.

## Communication
- Engineering is told 3 days before staging and production steps.
- Support is told before production, in case customers notice short delays.
- Staging may be unavailable for a few hours on December 18.

## Risks
- An API removed in the new version breaks a deployment: found by the staging test.
- Nodes fail to drain because of strict disruption budgets: the on-call lead may relax them for the window.
- Capacity during the move: the new pool is added first so that capacity never drops.

## What to do when something goes wrong
- **A workload fails on staging:** stop, fix, and repeat the staging test; production waits.
- **Production errors rise during the drain:** pause and roll back.
- **Unsure whether a change is safe:** ask the on-call lead before continuing.

## Related documents
Release process, Terraform module guide, Capacity plan 2027, Incident response runbook.

Owner: Platform, platform@acme.test.
