"""Claude Max usage cap: calls per rolling 5 h and tokens per UTC day (Redis)."""

import time
import uuid
from datetime import UTC, datetime
from typing import Any

from .errors import GatewayError

CALLS_KEY = "warden:claude:calls"
WINDOW_S = 5 * 3600
TOKENS_TTL_S = 48 * 3600


def _tokens_key() -> str:
    return f"warden:claude:tokens:{datetime.now(UTC).date().isoformat()}"


class UsageCap:
    def __init__(self, redis: Any, max_calls_per_5h: int, max_tokens_per_day: int) -> None:
        self.redis = redis
        self.max_calls = max_calls_per_5h
        self.max_tokens = max_tokens_per_day

    async def check(self) -> None:
        now = time.time()
        await self.redis.zremrangebyscore(CALLS_KEY, "-inf", now - WINDOW_S)
        calls = await self.redis.zcard(CALLS_KEY)
        tokens = int(await self.redis.get(_tokens_key()) or 0)
        if calls >= self.max_calls or tokens >= self.max_tokens:
            raise GatewayError(
                429, "BUDGET_EXCEEDED", "Claude Max usage cap reached", dispatched=False
            )

    async def record(self, tokens: int, cache_write: int = 0, cache_read: int = 0) -> None:
        """tokens = fresh input + output. Cache writes count in full, reads at 1/10 (rounded up)."""
        tokens += max(cache_write, 0) + -(-max(cache_read, 0) // 10)
        await self.redis.zadd(CALLS_KEY, {uuid.uuid4().hex: time.time()})
        await self.redis.expire(CALLS_KEY, WINDOW_S)
        key = _tokens_key()
        await self.redis.incrby(key, max(tokens, 0))
        await self.redis.expire(key, TOKENS_TTL_S)
