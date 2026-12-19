"""The Slack approval notice: one small JSON entry on the Redis stream the notifier reads.

Exactly five keys, all ids and labels: never an argument value, a provenance value or any content.
A failure to enqueue is logged and never touches the run.
"""

import asyncio
import json
import logging
from typing import Any

log = logging.getLogger(__name__)

STREAM = (
    "warden:notices"  # the notifier reads it with a consumer group (it acknowledges after posting)
)
TIMEOUT_S = 1.0  # a hung Redis must not hold up the run
STREAM_MAX = 1000  # a notifier that is down must not grow the stream without bound


class ApprovalNotices:
    def __init__(self, redis: Any) -> None:
        self._redis = redis

    async def approval_requested(
        self, approval_id: str, tool: str, requester: str, risk_tier: str
    ) -> None:
        notice = {
            "approval_id": approval_id,
            "tool": tool,
            "requester": requester,
            "risk_tier": risk_tier,
            "inbox_path": f"/approvals/{approval_id}",
        }
        try:
            async with asyncio.timeout(TIMEOUT_S):
                await self._redis.xadd(STREAM, {"notice": json.dumps(notice)}, maxlen=STREAM_MAX)
        except Exception as e:  # noqa: BLE001 - only the class is logged
            log.warning("approval notice %s not queued: %s", approval_id, type(e).__name__)
