---
title: "API gateway design"
source: wiki
confidentiality: internal
readers: [group:engineering]
integrity: trusted
owner: Engineering
effective: "2025-06-01"
updated: "2026-12-19"
---
# API gateway design

This document describes how the Acme API gateway handles connections, rate limits, timeouts, authentication and observability. It is written for engineers who change the gateway or build services behind it.

## Role of the gateway
The gateway is the single entry point for customer API traffic. It terminates TLS (with the edge gateway in front), authenticates the caller, applies rate limits, routes the request to a service in the API tier and records a trace id. Services behind it trust the gateway headers and never accept traffic directly from the internet.

## Connections
The connection pool limit was raised from 50 to 200 after the November latency alerts. Pool usage is graphed on the platform dashboard.
- Alert when pool usage stays above 80% for 5 minutes.
- Idle connections are closed after 60 seconds.
- A new limit change needs a review from Platform because it changes the load on Postgres.

## Rate limits
Per-tenant rate limits are enforced in the gateway, not in the services behind it. Limits are configured per plan.
- A request over the limit receives HTTP 429 with a Retry-After header.
- Limits are counted in Redis with a sliding window of 60 seconds.
- Internal services use a separate, higher limit. Never raise a customer limit without a ticket from Support or Sales.

## Timeouts
Upstream timeouts are 15 seconds. A request that exceeds it returns a 504 to the client and is logged with its trace id.
- Clients should retry with jittered backoff, never in a tight loop (see the November failover postmortem).
- Long-running exports use an asynchronous job and do not hold a gateway connection.

## Authentication
- API keys and OAuth tokens are checked at the gateway. Keys are stored hashed.
- Service tokens have the narrowest scope that works and are rotated every 90 days.

## Observability
Every request has a trace id, a status code and a latency. Dashboards show the p50, p95 and p99 latency per route. On-call is paged when the 5xx rate stays above 2% for 5 minutes.

## Changes
Gateway changes follow the Release process: reviewed pull request, canary at 5% of traffic and rollback on error budget burn. Infrastructure changes need two approvals (see the Coding standards).

## What to do when something goes wrong
- **Many 504 responses:** check the upstream service and the connection pool graph before raising timeouts.
- **Many 429 responses for one tenant:** check the plan limit and the client retry behaviour.
- **Pool exhausted:** page on-call; do not raise the limit without a review.

## Related documents
Architecture overview, Release process, Postmortem: November database failover.

Owner: Engineering, api-team@acme.test.
