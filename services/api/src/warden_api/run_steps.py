"""Who may work on a run step: Postgres is the truth, Redis streams only hint (see broker.py).

One row per step in `run_steps`; a partial unique index allows one live (ready or working) step per
run. A worker takes a step with `claim` (an owner id and a lease from the database clock), keeps it
with `renew`, and ends it with `finish`, which also inserts the next step in the same transaction:
a crash after `finish` and before the publish leaves a `ready` row that `unpublished` returns to
the reconciler. Every method is one statement or one transaction. Only ids and stages are stored.
"""

import uuid
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Claim:
    run_id: str
    seq: int
    stage: str
    owner: uuid.UUID
    attempt: int


@dataclass(frozen=True)
class Step:
    run_id: str
    seq: int
    stage: str


class RunSteps:
    def __init__(self, pool: Any, lease_s: float = 30, max_attempts: int = 3) -> None:
        self._pool = pool
        self.lease_s = lease_s
        self.max_attempts = max_attempts

    async def create(self, run_id: str, seq: int, stage: str) -> bool:
        """A new `ready` step. False when the step (or another live step of the run) exists."""
        got = await self._pool.fetchval(
            "INSERT INTO run_steps (run_id, seq, stage, status) VALUES ($1, $2, $3, 'ready')"
            " ON CONFLICT DO NOTHING RETURNING 1",
            run_id,
            seq,
            stage,
        )
        return got is not None

    async def claim(self, run_id: str, seq: int) -> Claim | None:
        owner = uuid.uuid4()
        row = await self._pool.fetchrow(
            "UPDATE run_steps SET status = 'working', owner = $3, attempts = attempts + 1,"
            " lease_until = now() + make_interval(secs => $4), started_at = coalesce(started_at, now())"
            " WHERE run_id = $1 AND seq = $2 AND attempts < $5"
            " AND (status = 'ready' OR (status = 'working' AND lease_until < now()))"
            " RETURNING stage, attempts",
            run_id,
            seq,
            owner,
            float(self.lease_s),
            self.max_attempts,
        )
        if row is None:
            return None
        return Claim(run_id, seq, row["stage"], owner, row["attempts"])

    async def exhausted(self, run_id: str, seq: int) -> bool:
        """Mark the step dead when no attempt is left and nobody holds it. True only for the caller
        that changed it, so exactly one caller ends the run."""
        got = await self._pool.fetchval(
            "UPDATE run_steps SET status = 'dead', finished_at = now(), owner = NULL"
            " WHERE run_id = $1 AND seq = $2 AND attempts >= $3"
            " AND (status = 'ready' OR (status = 'working' AND lease_until < now())) RETURNING 1",
            run_id,
            seq,
            self.max_attempts,
        )
        return got is not None

    async def renew(self, claim: Claim) -> bool:
        got = await self._pool.fetchval(
            "UPDATE run_steps SET lease_until = now() + make_interval(secs => $4)"
            " WHERE run_id = $1 AND seq = $2 AND owner = $3 AND status = 'working' RETURNING 1",
            claim.run_id,
            claim.seq,
            claim.owner,
            float(self.lease_s),
        )
        return got is not None

    async def finish(self, claim: Claim, next_stage: str | None) -> int | None:
        """This step done and the next one `ready`, in one transaction. The next seq (0 when there
        is none); None when the lease was lost (another owner, or the step is not working)."""
        async with self._pool.acquire() as conn, conn.transaction():
            got = await conn.fetchval(
                "UPDATE run_steps SET status = 'done', finished_at = now(), lease_until = NULL"
                " WHERE run_id = $1 AND seq = $2 AND owner = $3 AND status = 'working' RETURNING 1",
                claim.run_id,
                claim.seq,
                claim.owner,
            )
            if got is None:
                return None
            if next_stage is None:
                return 0
            await conn.execute(
                "INSERT INTO run_steps (run_id, seq, stage, status) VALUES ($1, $2, $3, 'ready')",
                claim.run_id,
                claim.seq + 1,
                next_stage,
            )
            return claim.seq + 1

    async def retry(self, claim: Claim) -> bool:
        """Back to `ready` at once and the attempt given back (a clean stop or a busy model)."""
        got = await self._pool.fetchval(
            "UPDATE run_steps SET status = 'ready', owner = NULL, lease_until = NULL,"
            " attempts = greatest(attempts - 1, 0)"
            " WHERE run_id = $1 AND seq = $2 AND owner = $3 AND status = 'working' RETURNING 1",
            claim.run_id,
            claim.seq,
            claim.owner,
        )
        return got is not None

    async def unpublished(self, older_than_s: float = 5, limit: int = 200) -> list[Step]:
        """Ready steps older than `older_than_s` and working steps whose lease is over: the reconciler
        publishes them again (a duplicate message is harmless, `claim` decides)."""
        rows = await self._pool.fetch(
            "SELECT run_id, seq, stage FROM run_steps WHERE"
            " (status = 'ready' AND created_at < now() - make_interval(secs => $1))"
            " OR (status = 'working' AND lease_until < now()) ORDER BY created_at LIMIT $2",
            float(older_than_s),
            limit,
        )
        return [Step(r["run_id"], r["seq"], r["stage"]) for r in rows]
