"""Login throttling in Redis.

An attempt is *reserved* before the slow password verify (one atomic Lua script checks both
counters and increments them), so N parallel guesses can never exceed a limit: the counters hold
failures plus attempts in flight. A success clears the user counter and gives the IP slot back;
an attempt that never reached a verify is released. Limits: 5 per username and 20 per IP per
15 min. Unknown usernames are counted exactly like known ones (no existence leak). For existing
users the state is mirrored to user_credentials.failed_count / locked_until for the admin view.
"""

from typing import Any

from warden_common.errors import WardenError

TTL_S = 15 * 60
USER_LIMIT = 5
IP_LIMIT = 20

# KEYS: user, ip. ARGV: user limit, ip limit, ttl. Returns the user count after reserving, or
# -1 when the user is locked, -2 when the IP is blocked (nothing is incremented then).
_RESERVE = """
local u = tonumber(redis.call('GET', KEYS[1]) or '0')
local i = tonumber(redis.call('GET', KEYS[2]) or '0')
if u >= tonumber(ARGV[1]) then return -1 end
if i >= tonumber(ARGV[2]) then return -2 end
u = redis.call('INCR', KEYS[1])
redis.call('EXPIRE', KEYS[1], ARGV[3], 'NX')
redis.call('INCR', KEYS[2])
redis.call('EXPIRE', KEYS[2], ARGV[3], 'NX')
return u
"""

# KEYS: user counter, lock flag. ARGV: user limit, ttl. Once the counter is at the limit the lock
# runs 15 min from now; returns 1 only for the failure that sets the flag (reported once).
_FAILED = """
local n = tonumber(redis.call('GET', KEYS[1]) or '0')
if n < tonumber(ARGV[1]) then return 0 end
redis.call('EXPIRE', KEYS[1], ARGV[2])
if redis.call('SET', KEYS[2], '1', 'EX', ARGV[2], 'NX') then return 1 end
return 0
"""

# Give a reservation back, never below zero (KEYS: user, ip; either may be absent).
_RELEASE = """
for _, k in ipairs(KEYS) do
  local v = tonumber(redis.call('GET', k) or '0')
  if v > 1 then redis.call('DECR', k) elseif v == 1 then redis.call('DEL', k) end
end
return 1
"""


def user_key(username: str) -> str:
    return f"warden:login:user:{username}"


def ip_key(ip: str) -> str:
    return f"warden:login:ip:{ip}"


def lock_key(username: str) -> str:
    return f"warden:login:lock:{username}"  # set once per lockout so it is reported once


class LoginLocked(WardenError):
    """429 LOGIN_LOCKED; `reason` is what refused it: "user" (locked username) or "ip"."""

    def __init__(self, reason: str) -> None:
        super().__init__("LOGIN_LOCKED", "too many failed attempts, try again later", 429)
        self.reason = reason


class Throttle:
    def __init__(self, redis: Any) -> None:
        self.r = redis

    async def check(self, username: str, ip: str) -> None:
        """Reserve an attempt or raise 429 LOGIN_LOCKED (locked username or blocked IP)."""
        res = int(
            await self.r.eval(
                _RESERVE, 2, user_key(username), ip_key(ip), USER_LIMIT, IP_LIMIT, TTL_S
            )
        )
        if res < 0:
            raise LoginLocked("user" if res == -1 else "ip")

    async def release(self, username: str, ip: str) -> None:
        """The reserved attempt never reached a verify (server busy): it does not count."""
        await self.r.eval(_RELEASE, 2, user_key(username), ip_key(ip))

    async def failed(self, username: str, ip: str) -> bool:
        """The reserved attempt failed (it stays counted). True when this failure is the one
        that locked the username (so the caller records the lockout once). Redis only: the
        caller mirrors the state to the database in the same transaction as its audit event
        (mirror_failed), identically for known and unknown usernames."""
        locked = await self.r.eval(
            _FAILED, 2, user_key(username), lock_key(username), USER_LIMIT, TTL_S
        )
        return bool(locked)

    async def failure_count(self, username: str) -> int:
        return int(await self.r.get(user_key(username)) or 0)

    async def succeeded(self, username: str, ip: str | None = None) -> None:
        """A verified login: clear the username's counter and give its IP slot back."""
        await self.r.delete(user_key(username), lock_key(username))
        if ip is not None:
            await self.r.eval(_RELEASE, 1, ip_key(ip))

    async def first_blocked_log(self, username: str, ip: str, reason: str) -> bool:
        """True at most once per refusal key and window: whether a refused attempt is written to
        auth_events (append-only, so a flood must not grow it). The key is the actual reason: a
        blocked IP dedupes on the IP alone, so random usernames from it create no keys or rows;
        a locked username (IP not blocked) dedupes on the username."""
        key = (
            f"warden:login:blocked-logged:ip:{ip}"
            if reason == "ip"
            else f"warden:login:blocked-logged:user:{username}"
        )
        return bool(await self.r.set(key, "1", ex=TTL_S, nx=True))


async def mirror_failed(conn: Any, username: str, count: int, locked: bool) -> None:
    """user_credentials.failed_count / locked_until for the admin view. Always executed, so
    a known and an unknown username do the same statements (0 rows for unknown)."""
    await conn.execute(
        "UPDATE user_credentials SET failed_count = $2, "
        "locked_until = CASE WHEN $3 THEN now() + make_interval(secs => $4) ELSE locked_until END "
        "WHERE principal_id = $1",
        username,
        count,
        locked,
        float(TTL_S),
    )


async def mirror_succeeded(conn: Any, username: str) -> None:
    await conn.execute(
        "UPDATE user_credentials SET failed_count = 0, locked_until = NULL WHERE principal_id = $1",
        username,
    )
