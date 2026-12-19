---
title: "Capacity plan 2027"
source: drive
confidentiality: confidential
readers: [group:platform, group:finance]
integrity: trusted
owner: Platform
effective: "2026-11-10"
updated: "2026-12-19"
---
# Capacity plan 2027

This plan forecasts Acme's infrastructure capacity needs for 2027, the purchase recommended to cover them, the assumptions and the review process. It is shared by Platform and Finance.

## Forecast
Projected 40% traffic growth in 2027.
- Traffic is expected to grow steadily, with peaks in March and November.
- Database size grows about 35% because exports and history are kept longer.
- The API tier scales horizontally; Postgres and Redis are the limits to watch.

## Recommendation
Buy reserved instances worth EUR 480k in February, saving about 28% versus on-demand pricing.
- The reservation covers the base load only. Peaks use on-demand capacity.
- The commitment is for 12 months. A three-year commitment was considered and rejected because the platform may change.

## Cost comparison
On-demand cost of the base load for the year: about EUR 667k. With reservation: about EUR 480k. The saving is about EUR 187k, or 28%.

## Review
Finance approves the purchase; Platform reviews utilisation every quarter and adjusts the plan.
1. January: Platform sends the final numbers to Finance.
2. February: Finance approves, Platform buys.
3. Each quarter: Platform reports utilisation; below 70% triggers a review.

## Assumptions
The forecast assumes steady customer growth and no new regions. If traffic grows faster than 40%, Platform brings the review forward and asks Finance for a revised budget before buying more capacity.

## Risks
- Traffic grows faster than planned, so peaks cost more on-demand.
- A migration reduces the base load, so the reservation is unused.
- Prices change; the reservation protects against increases only for the covered load.

## Relation to other plans
The purchase is a cost item in the infrastructure plan. It is approved on its own by Finance and is not part of any other cost target.

## What to do when something goes wrong
- **Utilisation is below 70% for two quarters:** Platform proposes a resale or a change.
- **A capacity alert fires:** follow the on-call process; do not buy capacity without Finance.

## Related documents
Kubernetes upgrade plan, Terraform module guide, Backup and restore runbook.

Owner: Platform, platform@acme.test.
