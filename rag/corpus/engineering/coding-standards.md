---
title: "Coding standards"
source: policy_repo
confidentiality: internal
readers: [group:engineering]
integrity: trusted
owner: Engineering
effective: "2025-01-10"
updated: "2026-07-08"
---
# Coding standards

These standards define the minimum quality bar for code merged at Acme.

## Rules
- Type annotations on all public functions.
- Tests with every change; a bug fix includes a test that fails without it.
- No secrets in code; use the secret manager.
- Small, reviewable pull requests, ideally under 400 changed lines.
- Two approvals for infrastructure changes; one for application code.

## Enforcement
CI runs the linter, type checker and tests on every pull request. A failing check blocks the merge.

Owner: Engineering, engineering-standards@acme.test.
