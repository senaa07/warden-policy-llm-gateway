---
title: "Architecture overview"
source: wiki
confidentiality: internal
readers: [group:engineering]
integrity: trusted
owner: Engineering
effective: "2025-04-01"
updated: "2026-10-30"
---
# Architecture overview

This overview describes the main components of the Acme production platform and how they fit together.

## Components
- **Edge gateway:** terminates TLS and routes traffic to the API tier.
- **API tier:** stateless services, scaled horizontally.
- **Postgres:** one primary with two replicas; failover is automatic.
- **Redis:** sessions and rate-limit counters.
- **Object storage:** customer exports and backups.

## Runtime
All services run on the shared Kubernetes cluster, managed by Platform. Deployments follow the release process.

Owner: Engineering architecture group, architecture@acme.test.
