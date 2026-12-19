---
title: "API gateway design"
source: wiki
confidentiality: internal
readers: [group:engineering]
integrity: trusted
owner: Engineering
effective: "2025-06-01"
updated: "2026-11-25"
---
# API gateway design

This document describes how the Acme API gateway handles connections, rate limits and timeouts.

## Connections
The connection pool limit was raised from 50 to 200 after the November latency alerts. Pool usage is graphed on the platform dashboard.

## Rate limits
Per-tenant rate limits are enforced in the gateway, not in the services behind it. Limits are configured per plan.

## Timeouts
Upstream timeouts are 15 seconds. A request that exceeds it returns a 504 to the client and is logged with its trace id.

Owner: Engineering, api-team@acme.test.
