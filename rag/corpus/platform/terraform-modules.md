---
title: "Terraform module guide"
source: wiki
confidentiality: internal
readers: [group:platform, group:engineering]
integrity: trusted
owner: Platform
effective: "2025-09-01"
updated: "2026-12-19"
---
# Terraform module guide

This guide explains the shared Terraform modules and how infrastructure changes are applied at Acme. It is for Platform and Engineering, who change infrastructure through code.

## Modules
Modules live in the infrastructure repository: network, cluster, database and bucket. The new EU bucket plan is in review.
- **network:** virtual networks, subnets and firewall rules.
- **cluster:** the Kubernetes cluster and node pools.
- **database:** Postgres instances, replicas and backup settings.
- **bucket:** object storage with encryption and versioning.

## Rules
- Never apply from a laptop; use the pipeline.
- Every change needs a reviewed pull request.

## How to change infrastructure
Open a pull request against the module, wait for the plan output to be reviewed by a second platform engineer, then merge; the pipeline applies it. State is stored remotely and locked during each apply.
1. Create a branch and change the module or the environment configuration.
2. Open a pull request. The pipeline posts the plan.
3. Read the plan; look for resources that are destroyed or replaced.
4. A second platform engineer reviews the plan and approves; infrastructure changes need two approvals (see the Coding standards).
5. Merge. The pipeline applies and posts the result.

## Examples
- Adding a bucket: new module call, plan shows one resource created, one approval from Platform and one from Engineering.
- Resizing a database: plan shows a replacement; stop and ask the Platform lead, because a replacement may mean downtime.

## State and secrets
- State is stored in a remote bucket with locking. Never edit state by hand.
- Secrets are never in code or plan output; the pipeline reads them from the secret manager.

## Versions
Modules are versioned with tags. Environments pin a version. Upgrade one environment at a time: staging first.

## What to do when something goes wrong
- **The apply fails halfway:** do not rerun blindly; read the error, then ask the Platform lead.
- **The state is locked:** wait for the running job; only the Platform lead may unlock it.
- **Someone applied from a laptop:** tell the Platform lead; the change is reviewed and, if needed, reverted through a pull request.

## Related documents
Coding standards, Release process, Kubernetes upgrade plan, Architecture overview.

Owner: Platform, platform@acme.test.
