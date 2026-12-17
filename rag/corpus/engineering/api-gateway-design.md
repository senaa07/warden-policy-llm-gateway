---
title: "API gateway design"
source: wiki
confidentiality: internal
readers: [group:engineering]
integrity: trusted
---
# API gateway design

Connection pool limit raised from 50 to 200 after the November latency alerts. Per-tenant rate limits are enforced in the gateway; timeouts are 15 seconds upstream.
