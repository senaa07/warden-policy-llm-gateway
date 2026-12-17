"""Login throttling in Redis: 5 failures per username per 15 min lock it for 15 min, and 20
failures per IP per 15 min block the IP. Keys hold a sha256 of the username, never the name."""

import hashlib
from typing import Any

WINDOW_S = 15 * 60
USER_FAILS = 5
IP_FAILS = 20


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


class LoginThrottle:
    def __init__(self, redis: Any) -> None:
        self.r = redis

    async def blocked(self, username: str, ip: str) -> bool:
        if await self.r.exists(f"warden:login:lock:{_h(username)}"):
            return True
        n = await self.r.get(f"warden:login:ip:{ip}")
        return n is not None and int(n) >= IP_FAILS

    async def failure(self, username: str, ip: str) -> bool:
        """Count a failure; True when this one locked the username."""
        ipk = f"warden:login:ip:{ip}"
        await self.r.incr(ipk)
        await self.r.expire(ipk, WINDOW_S, nx=True)
        uk = f"warden:login:fail:{_h(username)}"
        n = await self.r.incr(uk)
        await self.r.expire(uk, WINDOW_S, nx=True)
        if n >= USER_FAILS:
            await self.r.set(f"warden:login:lock:{_h(username)}", "1", ex=WINDOW_S)
            await self.r.delete(uk)
            return True
        return False

    async def success(self, username: str) -> None:
        await self.r.delete(f"warden:login:fail:{_h(username)}")
