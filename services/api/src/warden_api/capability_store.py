"""Where a run's capability token waits between its steps.

The api keeps it in the MAIN Redis (append only, never evicting: not cache-redis) so that every copy
sees the same one: a reissue revokes all earlier tokens of the run, so no copy may use a token it
remembers on its own. The token is sealed (own purpose label, run id as associated data) and expires
after `CAP_FRESH_S`, which is the age rule: what is still there is fresh. Anything else (missing,
altered, Redis down) is None and the caller asks the firewall for a new one. Never logged.

`MemoryCapabilities` is the same interface for one process without Redis (tests, the eval harness).
"""

import logging
import time
from typing import Any, Protocol

from warden_api.cache import Sealer

log = logging.getLogger(__name__)

CAP_FRESH_S = 600.0  # older than this is asked for again (the firewall's TTL is 15 min)
_PURPOSE = "capability"


class CapabilityStore(Protocol):
    async def get(self, run_id: str) -> str | None: ...
    async def put(self, run_id: str, token: str) -> None: ...
    async def drop(self, run_id: str) -> None: ...


class MemoryCapabilities:
    def __init__(self) -> None:
        self._tokens: dict[str, tuple[str, float]] = {}

    async def get(self, run_id: str) -> str | None:
        token, at = self._tokens.get(run_id, ("", 0.0))
        return token if token and time.monotonic() - at < CAP_FRESH_S else None

    async def put(self, run_id: str, token: str) -> None:
        self._tokens[run_id] = (token, time.monotonic())

    async def drop(self, run_id: str) -> None:
        self._tokens.pop(run_id, None)


def _key(run_id: str) -> str:
    return f"warden:cap:{run_id}"


class RedisCapabilities:
    def __init__(self, redis: Any, sealer: Sealer, ttl_s: float = CAP_FRESH_S) -> None:
        self._r, self._sealer, self._ttl_ms = redis, sealer, int(ttl_s * 1000)

    async def get(self, run_id: str) -> str | None:
        try:
            blob = await self._r.get(_key(run_id))
            plain = None if blob is None else self._sealer.open(_PURPOSE, blob, run_id)
            return None if plain is None else plain.decode()
        except Exception as e:  # noqa: BLE001 - any doubt is "none": the firewall issues a new one
            log.warning("capability of %s unreadable: %s", run_id, type(e).__name__)
            return None

    async def put(self, run_id: str, token: str) -> None:
        """A failure never fails the step, which holds the token already. An older one may then
        stay behind: it is revoked, and the executor's one recovery replaces it."""
        try:
            blob = self._sealer.seal(_PURPOSE, token.encode(), run_id)
            await self._r.set(_key(run_id), blob, px=self._ttl_ms)
        except Exception as e:  # noqa: BLE001 - class only
            log.warning("capability of %s not stored: %s", run_id, type(e).__name__)

    async def drop(self, run_id: str) -> None:
        try:
            await self._r.delete(_key(run_id))
        except Exception as e:  # noqa: BLE001 - it expires, and end_run revoked the token
            log.warning("capability of %s not dropped: %s", run_id, type(e).__name__)
