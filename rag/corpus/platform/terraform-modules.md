---
title: "Terraform module guide"
source: wiki
confidentiality: internal
readers: [group:platform, group:engineering]
integrity: trusted
owner: Platform
effective: "2025-09-01"
updated: "2026-11-18"
---
# Terraform module guide

This guide explains the shared Terraform modules and how infrastructure changes are applied.

## Modules
Modules live in the infrastructure repository: network, cluster, database and bucket. The new EU bucket plan is in review.

## Rules
- Never apply from a laptop; use the pipeline.
- Every change needs a reviewed pull request.

Owner: Platform, platform@acme.test.

## Changes
Open a pull request against the module, wait for the plan output to be reviewed by a second platform engineer, then merge; the pipeline applies it. State is stored remotely and locked during each apply.
