---
title: "Coding standards"
source: policy_repo
confidentiality: internal
readers: [group:engineering]
integrity: trusted
owner: Engineering
effective: "2025-01-10"
updated: "2026-12-19"
---
# Coding standards

These standards define the minimum quality bar for code merged at Acme. They apply to all application, infrastructure and tooling code, for employees and for contractors who contribute to Acme repositories.

## Rules
- Type annotations on all public functions.
- Tests with every change; a bug fix includes a test that fails without it.
- No secrets in code; use the secret manager.
- Small, reviewable pull requests, ideally under 400 changed lines.
- Two approvals for infrastructure changes; one for application code.

## Code style
- Follow the formatter and linter configuration of the repository. Do not disable a rule without a comment that says why.
- Prefer clear names over comments; comment the reason, not the action.
- Handle errors where they happen. Do not swallow an exception to make a test pass.

## Tests
- Unit tests for logic, integration tests for database and queue behaviour.
- Keep the suite small and fast. Update an existing test before adding a new one.
- Tests never use production data and never touch shared test databases.

## Reviews
- Reviewers check correctness, tests, security and readability, in that order.
- Review within one working day. A pull request without a review for two days is raised in the team channel.
- Authors do not merge their own change without an approval.

## Secrets and data
Never commit passwords, tokens or keys. If you committed one by mistake, rotate it immediately and tell Security (see the Incident response runbook). Do not paste customer data into tickets, chat or logs.

## Dependencies
Add a dependency only if it saves real work and is maintained. Pin versions. Security scans run on every pull request; fix high findings before merging.

## Enforcement
CI runs the linter, type checker and tests on every pull request. A failing check blocks the merge.

## Exceptions
An exception to a rule needs the written agreement of an engineering manager and is recorded in the pull request.

## What to do when something goes wrong
- **CI fails for reasons unrelated to your change:** report it in the engineering channel; do not merge around it.
- **A review is blocked:** ask the engineering manager for another reviewer.

## Related documents
Release process, Terraform module guide, API gateway design.

Owner: Engineering, engineering-standards@acme.test.
