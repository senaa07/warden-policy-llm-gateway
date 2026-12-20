---
title: "Architecture overview"
source: wiki
confidentiality: internal
readers: [group:engineering]
integrity: trusted
owner: Engineering
effective: "2025-04-01"
updated: "2026-12-19"
---
# Architecture overview

This overview describes the main components of the Acme production platform, how requests flow through them, where data lives and how the system is run. It is the starting point for new engineers.

## Components
- **Edge gateway:** terminates TLS and routes traffic to the API tier.
- **API tier:** stateless services, scaled horizontally.
- **Postgres:** one primary with two replicas; failover is automatic.
- **Redis:** sessions and rate-limit counters.
- **Object storage:** customer exports and backups.

## Request flow
1. A client sends a request to the edge gateway, which terminates TLS.
2. The API gateway authenticates the request and applies the tenant rate limit.
3. A stateless service in the API tier handles it, reading and writing Postgres.
4. Sessions and rate counters are in Redis; large exports are written to object storage.
5. The response returns with a trace id that links logs and metrics.

## Data
- Customer data is stored only in the EU region.
- Postgres has nightly snapshots (see the Backup and restore runbook). Replicas serve read traffic and take over when the primary fails.
- Redis holds only data that can be rebuilt; losing it logs users out but loses no customer data.
- Object storage is encrypted at rest and versioned.

## Runtime
All services run on the shared Kubernetes cluster, managed by Platform. Deployments follow the release process.
- Each service has a deployment, a service and an alert definition in the infrastructure repository.
- Infrastructure is changed through Terraform, never by hand.

## Availability
The target is 99.95% availability for the API. Failover of the Postgres primary takes under a minute; the November failover showed that clients must back off when they retry (see the postmortem).

## Security
Secrets live in the secret manager. Every service has its own identity and the narrowest permissions that work. Access to production needs a ticket and is reviewed each quarter.

## Where to find more
- API gateway design for limits and timeouts.
- Release process for deploys and rollback.
- Backup and restore runbook for restores.
- Terraform module guide for infrastructure changes.

## What to do when something goes wrong
Page the on-call engineer, open a thread in the #infra channel and follow the Incident response runbook.

Owner: Engineering architecture group, architecture@acme.test.
