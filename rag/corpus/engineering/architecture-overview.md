---
title: "Architecture overview"
source: wiki
confidentiality: internal
readers: [group:engineering]
integrity: trusted
---
# Architecture overview

Edge gateway, stateless API tier, Postgres primary with two replicas, Redis for sessions and rate limits, object storage for exports. All services run on the shared Kubernetes cluster.
