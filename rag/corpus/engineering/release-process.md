---
title: "Release process"
source: wiki
confidentiality: internal
readers: [group:engineering]
integrity: trusted
owner: Engineering
effective: "2025-05-01"
updated: "2026-11-30"
---
# Release process

This page describes how Acme ships code to production: cadence, canary and rollback.

## Process
- Trunk-based development; every merge to main is releasable.
- Deploys happen on Tuesdays and Thursdays.
- Each release runs as a canary at 5% of traffic for 30 minutes.
- Automatic rollback triggers when the error budget burns too fast.

## Freeze
Release freeze from December 22 to January 2; only security fixes with Security approval ship during the freeze.

Owner: Engineering, release-managers@acme.test.
