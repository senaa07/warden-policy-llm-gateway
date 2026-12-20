"""Who may start: the waiting line is the `queued` rows of `runs`, Postgres is the only truth.

`candidates` lists waiting runs in fair order (the user with the fewest runs in flight first, then
that user's oldest question). `claim` starts one: under one transaction-level advisory lock it checks
the room (runs in flight < `capacity()`), turns the row `running` and inserts step 1 in `run_steps`,
all in one transaction, so two api processes can never pass the limit together. `enqueue` inserts a
new waiting row under the same lock after the limits (per user, in total), so parallel posts cannot
pass them either. A run waiting for an approval is `waiting_approval`: not in flight. Nothing here
holds a question: the sealed text stays in the row until the start step has saved the checkpoint.
"""

import asyncio
from collections.abc import Callable, Collection
from dataclasses import dataclass
from typing import Any

from warden_common.errors import WardenError

# In flight: a running run with a live step. A run left `running` by an old process has none.
IN_FLIGHT = (
    "SELECT count(*) FROM runs r WHERE r.status = 'running' AND r.ended_at IS NULL"
    " AND EXISTS (SELECT 1 FROM run_steps s WHERE s.run_id = r.id AND s.status IN ('ready','working'))"
)
LOCK_KEY = 7264401  # pg_advisory_xact_lock: admission and enqueue decide one after the other
DEFAULT_MAX = 100
DEFAULT_USER_MAX = 10
DEFAULT_IN_FLIGHT_USER = 4  # runs of one user in flight at once; the rest of its runs wait
# the in-flight runs of the user of run `r` (same meaning as IN_FLIGHT)
_USER_FLIGHT = (
    "(SELECT count(*) FROM runs f WHERE f.user_id = r.user_id AND f.status = 'running'"
    " AND f.ended_at IS NULL AND EXISTS (SELECT 1 FROM run_steps s WHERE s.run_id = f.id"
    " AND s.status IN ('ready','working')))"
)


@dataclass(frozen=True)
class Admitted:
    user_id: str
    agent_id: str
    expired: bool


class Admission:
    def __init__(
        self,
        pool: Any,
        capacity: Callable[[], int],
        max_wait_s: float = 3600,
        max_total: int = DEFAULT_MAX,
        max_per_user: int = DEFAULT_USER_MAX,
        in_flight_per_user: int = DEFAULT_IN_FLIGHT_USER,
    ) -> None:
        self._pool = pool
        self._capacity = capacity
        self.max_wait_s, self.max_total, self.max_per_user = max_wait_s, max_total, max_per_user
        self.in_flight_per_user = in_flight_per_user
        self.wake = asyncio.Event()

    def kick(self) -> None:
        """A new question, or a run that ended or paused: look at the line now."""
        self.wake.set()

    async def in_flight(self) -> int:
        return int(await self._pool.fetchval(IN_FLIGHT))

    async def waiting(self) -> tuple[int, float]:
        """(all waiting, oldest wait in seconds): the admin page only, never shown to a user."""
        row = await self._pool.fetchrow(
            "SELECT count(*) AS n, coalesce(extract(epoch FROM now() - min(queued_at)), 0) AS age"
            " FROM runs WHERE status = 'queued' AND ended_at IS NULL"
        )
        return int(row["n"]), float(row["age"])

    async def candidates(self, skip: Collection[str] = (), limit: int = 1) -> list[str]:
        """Waiting runs, the users with the fewest runs in flight first; a user at its in-flight
        limit is left out (its runs wait for its own runs to end)."""
        rows = await self._pool.fetch(
            "SELECT r.id FROM runs r WHERE r.status = 'queued' AND r.ended_at IS NULL"
            f" AND r.id <> ALL($1::text[]) AND {_USER_FLIGHT} < $3"
            f" ORDER BY {_USER_FLIGHT}, r.queued_at, r.id LIMIT $2",
            list(skip),
            limit,
            self.in_flight_per_user or 1_000_000,
        )
        return [r["id"] for r in rows]

    async def claim(self, run_id: str) -> Admitted | None:
        """Start the run: None when there is no room or it is no longer waiting. A run that waited
        longer than the limit (database clock) ends `RUN_EXPIRED` here and gets no step."""
        async with self._pool.acquire() as conn, conn.transaction():
            await conn.execute("SELECT pg_advisory_xact_lock($1)", LOCK_KEY)
            running = await conn.fetchval(IN_FLIGHT)
            if running >= self._capacity():
                return None
            if (
                self.in_flight_per_user
                and (
                    await conn.fetchval(
                        f"SELECT {_USER_FLIGHT} FROM runs r WHERE r.id = $1 AND r.status = 'queued'",
                        run_id,
                    )
                    or 0
                )
                >= self.in_flight_per_user
            ):
                return None  # this user has enough runs going: the run waits
            row = await conn.fetchrow(
                "WITH old AS (SELECT id, coalesce(queued_at < now() - make_interval(secs => $2),"
                " false) AS expired FROM runs WHERE id = $1 AND status = 'queued'"
                " AND ended_at IS NULL FOR UPDATE)"
                " UPDATE runs r SET queued_query = CASE WHEN old.expired THEN NULL"
                " ELSE r.queued_query END,"
                " status = CASE WHEN old.expired THEN 'failed'::run_status"
                " ELSE 'running'::run_status END,"
                " error = CASE WHEN old.expired THEN 'RUN_EXPIRED' END,"
                " ended_at = CASE WHEN old.expired THEN now() END,"
                " started_at = CASE WHEN old.expired THEN r.started_at ELSE now() END"
                " FROM old WHERE r.id = old.id RETURNING r.user_id, r.agent_id, old.expired",
                run_id,
                float(self.max_wait_s),
            )
            if row is None:
                return None
            if not row["expired"]:
                await conn.execute(
                    "INSERT INTO run_steps (run_id, seq, stage, status)"
                    " VALUES ($1, 1, 'control', 'ready')",
                    run_id,
                )
            return Admitted(row["user_id"], row["agent_id"], bool(row["expired"]))

    async def enqueue(
        self, run_id: str, agent: str, user: str, sha: bytes, sealed: bytes,
        restricted_from: str | None = None,
    ) -> None:  # fmt: skip
        """Insert a waiting row. QUEUE_USER_LIMIT / QUEUE_FULL are decided in this transaction."""
        async with self._pool.acquire() as conn, conn.transaction():
            await conn.execute("SELECT pg_advisory_xact_lock($1)", LOCK_KEY)
            total, mine = await conn.fetchrow(
                "SELECT count(*), count(*) FILTER (WHERE user_id = $1) FROM runs"
                " WHERE status = 'queued' AND ended_at IS NULL",
                user,
            )
            if self.max_per_user and mine >= self.max_per_user:
                raise WardenError("QUEUE_USER_LIMIT", "you have too many waiting questions", 429)
            if total >= self.max_total:
                raise WardenError("QUEUE_FULL", "too many questions are waiting", 503)
            await conn.execute(
                "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, mode, source, status,"
                " queued_query, queued_at, restricted_from) VALUES ($1, $2, $3, $4, 'warden', 'web',"
                " 'queued', $5, now(), $6)",
                run_id,
                agent,
                user,
                sha,
                sealed,
                restricted_from,
            )
        self.kick()


async def cancel_waiting(conn: Any, user_id: str) -> list[str]:
    """In the caller's transaction: end every waiting run of the user (RUN_CANCELLED, question wiped).
    Returns their ids; `WebRuns.end_cancelled` then takes them off the parked set and writes the
    event. Used when the user's sessions are revoked by a password change or the account is
    disabled: what the user asked before must not run on."""
    rows = await conn.fetch(
        "UPDATE runs SET status = 'failed', error = 'RUN_CANCELLED', ended_at = now(),"
        " queued_query = NULL WHERE user_id = $1 AND status = 'queued' RETURNING id",
        user_id,
    )
    return [r["id"] for r in rows]
