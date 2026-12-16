---
title: "Postmortem: November database failover"
source: wiki
confidentiality: internal
readers: [group:engineering, group:security]
integrity: trusted
---
# Postmortem: database failover

Primary failed over at 02:14 UTC; replica promoted in 38 seconds. Writes were rejected for 4 minutes because clients retried too aggressively. Actions: jittered backoff, a planned failover test on December 17.
