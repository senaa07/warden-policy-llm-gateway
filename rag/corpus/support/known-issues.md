---
title: "Known issues"
source: wiki
confidentiality: internal
readers: [group:support, group:engineering]
integrity: trusted
---
# Known issues

CSV export times out above 200k rows (workaround: split by date). Webhook retries can duplicate events for up to 10 minutes after a failover.
