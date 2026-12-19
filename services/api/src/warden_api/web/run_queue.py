"""The run queue: ids and turn order in the main Redis, the truth in Postgres.

A `queued` run is a `runs` row with its question sealed in `queued_query`. Redis holds only run ids:
`warden:q:owner` (hash run id -> user: membership, count and owner), `warden:q:users` (list of users
with waiting runs, in turn order), `warden:q:u:<user>` (that user's run ids) and `warden:q:wake`
(one token per enqueue, so idle workers block instead of polling). Every change is one Lua script,
so the count cannot drift, an id is never in the queue twice, and a user is in `users` exactly while
the user has waiting runs. One user may hold `max_per_user` waiting ids (parked runs count), decided in the enqueue script. Turn order: each dequeue takes the first user, pops one of the user's ids
and puts the user at the back when more remain, so one user's burst never starves the others.

Redis is only a hint of who is waiting. The claim in `worker.py` (`UPDATE ... WHERE status='queued'`)
is the only way a run starts; `reconcile` pushes back queued rows Redis lost (flush, restart).
Nothing here is logged beyond exception classes; no question ever reaches Redis.
"""

import logging
from collections.abc import Collection
from typing import Any

import asyncpg
from warden_common.errors import WardenError

log = logging.getLogger(__name__)

OWNER = "warden:q:owner"
USERS = "warden:q:users"
WAKE = "warden:q:wake"
DEFAULT_MAX = 100
DEFAULT_USER_MAX = 10  # waiting runs of one user (WARDEN_QUEUE_MAX_PER_USER)


def user_key(user: str) -> str:
    return f"warden:q:u:{user}"


# KEYS: owner, users, wake. ARGV: user, run id, max, user key, workers, per-user max (0 = no check),
# the user's parked runs (not in Redis, but they wait). 1 = queued (or already queued), 0 = full,
# 2 = the user already has the per-user maximum waiting. Decided here, so parallel posts cannot pass it.
_ENQUEUE = """
if redis.call('HEXISTS', KEYS[1], ARGV[2]) == 1 then return 1 end
if tonumber(ARGV[6]) > 0 and redis.call('LLEN', ARGV[4]) + tonumber(ARGV[7]) >= tonumber(ARGV[6]) then return 2 end
if redis.call('HLEN', KEYS[1]) >= tonumber(ARGV[3]) then return 0 end
redis.call('HSET', KEYS[1], ARGV[2], ARGV[1])
if redis.call('RPUSH', ARGV[4], ARGV[2]) == 1 then redis.call('RPUSH', KEYS[2], ARGV[1]) end
redis.call('RPUSH', KEYS[3], '1')
redis.call('LTRIM', KEYS[3], -tonumber(ARGV[5]), -1)
return 1
"""

# KEYS: owner, users. ARGV: user key prefix. The next run id, or false when nothing waits.
_DEQUEUE = """
local u = redis.call('LPOP', KEYS[2])
if not u then return false end
local k = ARGV[1] .. u
local id = redis.call('LPOP', k)
if redis.call('LLEN', k) > 0 then redis.call('RPUSH', KEYS[2], u) end
if not id then return false end
redis.call('HDEL', KEYS[1], id)
return id
"""

# KEYS: owner, users. ARGV: user, run id, user key. 1 when it was queued.
_REMOVE = """
if redis.call('HDEL', KEYS[1], ARGV[2]) == 0 then return 0 end
redis.call('LREM', ARGV[3], 0, ARGV[2])
if redis.call('LLEN', ARGV[3]) == 0 then redis.call('LREM', KEYS[2], 0, ARGV[1]) end
return 1
"""

# KEYS: owner, users. ARGV: run id, user key prefix. 1-based place in dequeue order, or false.
# Round r serves the (r+1)-th run of every user that has more than r waiting, in `users` order.
_POSITION = """
local u = redis.call('HGET', KEYS[1], ARGV[1])
if not u then return false end
local i = redis.call('LPOS', ARGV[2] .. u, ARGV[1])
if not i then return false end
local users = redis.call('LRANGE', KEYS[2], 0, -1)
local ahead, before = 0, 0
local seen = false
for _, v in ipairs(users) do
  local n = redis.call('LLEN', ARGV[2] .. v)
  ahead = ahead + math.min(n, i)
  if v == u then seen = true elseif (not seen) and n > i then before = before + 1 end
end
if not seen then return false end
return ahead + before + 1
"""


async def cancel_waiting(conn: Any, user_id: str) -> list[str]:
    """In the caller's transaction: end every waiting run of the user (RUN_CANCELLED, question wiped).
    Returns their ids; `WebRuns.end_cancelled` then takes them out of Redis and the parked set. Used when
    the user's sessions are revoked by a password change or the account is disabled: what the user
    asked before must not run on."""
    rows = await conn.fetch(
        "UPDATE runs SET status = 'failed', error = 'RUN_CANCELLED', ended_at = now(),"
        " queued_query = NULL WHERE user_id = $1 AND status = 'queued' RETURNING id",
        user_id,
    )
    return [r["id"] for r in rows]


def _unavailable(e: Exception) -> WardenError:
    return WardenError("QUEUE_UNAVAILABLE", "the run queue is not available", 503)


class RunQueue:
    def __init__(
        self,
        redis: Any,
        max_waiting: int = DEFAULT_MAX,
        workers: int = 4,
        max_per_user: int = DEFAULT_USER_MAX,
    ) -> None:
        self._r = redis
        self.max_waiting = max_waiting
        self.max_per_user = max_per_user
        self.workers = workers  # wake tokens beyond one per worker are never useful
        # runs parked behind a lead (worker.py): still `queued` in Postgres, out of Redis, but they
        # count toward both limits like any waiting run: run id -> user
        self.parked: dict[str, str] = {}

    async def enqueue(self, user: str, run_id: str, per_user: bool = True) -> None:
        """QUEUE_FULL (503) at the limit, QUEUE_USER_LIMIT (429) when the user already has the
        maximum waiting, QUEUE_UNAVAILABLE (503) when Redis fails. Idempotent. `per_user=False` for
        a run that was admitted before (reconcile, a parked run rejoining): it is never lost to a limit
        that was lowered meanwhile."""
        try:
            ok = await self._r.eval(
                _ENQUEUE,
                3,
                OWNER,
                USERS,
                WAKE,
                user,
                run_id,
                max(0, self.max_waiting - len(self.parked.keys() - {run_id})),
                user_key(user),
                self.workers,
                self.max_per_user if per_user else 0,
                sum(1 for r, u in self.parked.items() if u == user and r != run_id),
            )
        except Exception as e:
            raise _unavailable(e) from e
        if int(ok) == 2:
            raise WardenError("QUEUE_USER_LIMIT", "you already have several runs waiting", 429)
        if int(ok) != 1:
            raise WardenError("QUEUE_FULL", "too many runs are waiting, try again shortly", 503)

    async def dequeue(self) -> str | None:
        """The next run id in turn order, or None when nothing waits. Redis errors propagate (the
        worker backs off); the id is out of Redis once returned, `reconcile` brings it back if the
        caller dies before claiming it."""
        got = await self._r.eval(_DEQUEUE, 2, OWNER, USERS, "warden:q:u:")
        if not got:
            return None
        return got.decode() if isinstance(got, bytes) else str(got)

    async def waiting(self) -> int:
        """How many ids wait in Redis (errors propagate: the worker backs off)."""
        return int(await self._r.hlen(OWNER))

    async def wait(self, timeout_s: int = 2) -> None:
        """Sleep until an enqueue (or the timeout). One token per enqueue: a worker that finds the
        queue empty blocks here and wakes at once, with no polling."""
        await self._r.blpop([WAKE], timeout=timeout_s)

    async def remove(self, user: str, run_id: str) -> bool:
        try:
            return (
                int(await self._r.eval(_REMOVE, 2, OWNER, USERS, user, run_id, user_key(user))) == 1
            )
        except Exception as e:
            raise _unavailable(e) from e

    async def position(self, run_id: str) -> int | None:
        """1-based place in dequeue order; None when not in Redis or Redis fails."""
        try:
            pos = await self._r.eval(_POSITION, 2, OWNER, USERS, run_id, "warden:q:u:")
        except Exception as e:  # noqa: BLE001 - a missing number never fails a read
            log.warning("queue position unavailable: %s", type(e).__name__)
            return None
        return int(pos) if pos else None

    async def counts(self) -> dict[str, int]:
        try:
            return {
                "waiting": int(await self._r.hlen(OWNER)),
                "users": int(await self._r.llen(USERS)),
            }
        except Exception as e:  # noqa: BLE001 - admin numbers only
            log.warning("queue counts unavailable: %s", type(e).__name__)
            return {"waiting": 0, "users": 0}

    async def reconcile(self, pool: asyncpg.Pool, skip: Collection[str] = ()) -> int:
        """Push back queued rows that Redis lost, oldest first. Idempotent and safe beside an enqueue:
        a row already in `warden:q:owner` is skipped by the script itself, and one that is claimed or
        cancelled meanwhile is a harmless id (the claim refuses it, and dequeue then drops it). Rows
        newer than a few seconds are left to their own enqueue; `skip` holds runs this process is
        still ending (refused by the queue). Returns how many were pushed.

        Known limit: the bound counts ids in Redis. After a Redis flush, rows lost from it plus new
        posts before the next reconcile can make up to about twice the limit wait, and the newer
        ones run first. Temporary, and nothing is lost or run twice."""
        rows = await pool.fetch(
            "SELECT id, user_id FROM runs WHERE status = 'queued' AND queued_query IS NOT NULL"
            " AND ended_at IS NULL AND queued_at < now() - interval '3 seconds'"
            " ORDER BY queued_at, id LIMIT $1",
            self.max_waiting * 2,
        )
        pushed = 0
        for r in rows:
            if r["id"] in skip:
                continue
            try:
                if await self._r.hexists(OWNER, r["id"]):
                    continue
                await self.enqueue(r["user_id"], r["id"], per_user=False)
                pushed += 1
            except WardenError as e:
                if e.code == "QUEUE_FULL":
                    break  # the rest wait for room; the next pass retries
                raise
        return pushed
