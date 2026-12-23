"""Who may work on a run step: Postgres is the truth, Redis streams only hint (see broker.py).

One row per step in `run_steps`; a partial unique index allows one live (ready or working) step per
run. A worker takes a step with `claim` (an owner id and a lease from the database clock), keeps it
with `renew`, and ends it with `finish`, which also inserts the next step in the same transaction:
a crash after `finish` and before the publish leaves a `ready` row that `unpublished` returns to
the reconciler. Every method is one statement or one transaction. Only ids and stages are stored.
The rows are deleted once the run has ended (`run_cleanup`).
"""

import uuid
from dataclasses import dataclass
from typing import Any

import asyncpg

from warden_api.run_cleanup import forget_quietly, sweep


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
    status: str = "ready"


# A run's own time limits (RUN_TIMEOUT when over). The age leaves out the waits for approvals (no
# step is live then); the working time counts every try of every step, failed ones and waits between
# tries too, so a model that stays busy cannot keep a run going for ever.
MAX_AGE_S = 3600.0
MAX_WORK_S = 300.0
_AGE = "sum(extract(epoch FROM coalesce(finished_at, now()) - created_at))"
# A working row counts only up to its lease (the api that held it may be gone: that is not work),
# a stopped one keeps what it worked in worked_s.
_END = (
    "coalesce(finished_at, CASE WHEN status = 'working' AND lease_until IS NOT NULL"
    " THEN least(now(), lease_until) ELSE now() END)"
)
_WORK = (
    "coalesce(sum(worked_s + extract(epoch FROM " + _END + " - started_at))"
    " FILTER (WHERE started_at IS NOT NULL), 0)"
    " + coalesce(sum(worked_s) FILTER (WHERE started_at IS NULL), 0)"
)


class RunSteps:
    def __init__(
        self, pool: Any, lease_s: float = 30, max_attempts: int = 3, hint_s: float = 30
    ) -> None:
        self._pool = pool
        self.hint_s = hint_s
        self.lease_s = lease_s
        self.max_attempts = max_attempts

    async def forget(self, run_id: str) -> None:
        """The run's end is recorded: drop its steps and checkpoints (nothing for a live run)."""
        await forget_quietly(self._pool, run_id)

    async def sweep(self) -> int:
        return await sweep(self._pool)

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

    async def append(self, run_id: str, stage: str) -> int | None:
        """The run's next step, `ready` (a resume after an approval). None while the run still has a
        live step: one execution of a run at a time."""
        try:
            return int(
                await self._pool.fetchval(
                    "INSERT INTO run_steps (run_id, seq, stage, status)"
                    " SELECT $1, coalesce(max(seq), 0) + 1, $2, 'ready' FROM run_steps WHERE run_id = $1"
                    " RETURNING seq",
                    run_id,
                    stage,
                )
            )
        except asyncpg.UniqueViolationError:
            return None

    async def claim(self, run_id: str, seq: int) -> Claim | None:
        owner = uuid.uuid4()
        row = await self._pool.fetchrow(
            "UPDATE run_steps SET status = 'working', owner = $3, attempts = attempts + 1,"
            " lease_until = now() + make_interval(secs => $4),"
            # a takeover leaves out the time nobody worked on the step (beyond the lease it held)
            " started_at = CASE WHEN status = 'working' AND started_at IS NOT NULL"
            " THEN started_at + (now() - lease_until) ELSE coalesce(started_at, now()) END"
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

    async def run_ended(self, run_id: str) -> bool:
        """The run's end is recorded (or the row is gone): only then is a step marked as handled.
        `ended_at` alone is the firewall's stamp, written before the api records the status."""
        return bool(
            await self._pool.fetchval(
                "SELECT NOT EXISTS (SELECT 1 FROM runs WHERE id = $1"
                " AND status::text IN ('queued', 'running', 'waiting_approval'))",
                run_id,
            )
        )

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

    async def retry(self, claim: Claim, give_back: bool = False) -> bool:
        """Back to `ready` at once. The attempt is given back only when nothing was sent (a busy
        model); any other interruption counts, so the next attempt asks the outcome first."""
        got = await self._pool.fetchval(
            "UPDATE run_steps SET status = 'ready', owner = NULL, lease_until = NULL,"
            " attempts = attempts - $4, hinted_at = now(),"
            # a stop (not a busy model) saves the time worked and ends this stretch
            " worked_s = CASE WHEN $4 = 0 AND started_at IS NOT NULL THEN worked_s + extract(epoch"
            " FROM least(now(), coalesce(lease_until, now())) - started_at) ELSE worked_s END,"
            " started_at = CASE WHEN $4 = 0 THEN NULL ELSE started_at END"
            " WHERE run_id = $1 AND seq = $2 AND owner = $3 AND status = 'working' RETURNING 1",
            claim.run_id,
            claim.seq,
            claim.owner,
            1 if give_back else 0,
        )
        return got is not None

    async def unpublished(self, limit: int = 200) -> list[Step]:
        """Rows the reconciler should publish again, marked `hinted_at = now()` in the same
        statement (SKIP LOCKED: two processes never take the same row): ready steps not hinted for
        `hint_s`, and working steps whose lease is over and not hinted for a lease. A duplicate
        message is harmless, `claim` decides."""
        rows = await self._pool.fetch(
            "UPDATE run_steps SET hinted_at = now() WHERE (run_id, seq) IN ("
            " SELECT run_id, seq FROM run_steps WHERE"
            " (status = 'ready' AND hinted_at < now() - make_interval(secs => $1))"
            " OR (status = 'working' AND lease_until < now()"
            "     AND hinted_at < now() - make_interval(secs => $2))"
            " ORDER BY created_at LIMIT $3 FOR UPDATE SKIP LOCKED)"
            " RETURNING run_id, seq, stage, status",
            float(self.hint_s),
            float(self.lease_s),
            limit,
        )
        return [Step(r["run_id"], r["seq"], r["stage"], r["status"]) for r in rows]

    async def ready_counts(self) -> dict[str, int]:
        rows = await self._pool.fetch(
            "SELECT stage, count(*) AS n FROM run_steps WHERE status = 'ready' GROUP BY stage"
        )
        return {r["stage"]: int(r["n"]) for r in rows}

    async def dead_unended(self, older_than_s: float = 5, limit: int = 100) -> list[Step]:
        """Dead steps whose run was not ended yet (a crash between `exhausted` and `end_run`)."""
        rows = await self._pool.fetch(
            "SELECT run_id, seq, stage, status FROM run_steps WHERE status = 'dead'"
            " AND ended_at IS NULL AND finished_at < now() - make_interval(secs => $1)"
            " ORDER BY finished_at LIMIT $2",
            float(older_than_s),
            limit,
        )
        return [Step(r["run_id"], r["seq"], r["stage"], r["status"]) for r in rows]

    async def times(self, run_id: str) -> tuple[float, float]:
        """(age, working time) of the run in seconds, as defined above."""
        row = await self._pool.fetchrow(
            f"SELECT coalesce({_AGE}, 0) AS age, {_WORK} AS work FROM run_steps WHERE run_id = $1",
            run_id,
        )
        assert row is not None
        return float(row["age"]), float(row["work"])

    async def overdue(self, limit: int = 100) -> list[str]:
        """Runs with a live step that are over the age or working-time limit (also when nobody
        picks the step up)."""
        rows = await self._pool.fetch(
            f"SELECT run_id FROM run_steps WHERE run_id IN"
            f" (SELECT run_id FROM run_steps WHERE status IN ('ready', 'working'))"
            f" GROUP BY run_id HAVING {_AGE} > $1 OR {_WORK} > $2 LIMIT $3",
            MAX_AGE_S,
            MAX_WORK_S,
            limit,
        )
        return [r["run_id"] for r in rows]

    async def end_all(self, run_id: str) -> None:
        """The run is over: its live steps are dead and counted as ended (a working one loses its
        lease at the next renewal and writes nothing)."""
        await self._pool.execute(
            "UPDATE run_steps SET status = 'dead', finished_at = now(), ended_at = now(),"
            " owner = NULL, lease_until = NULL WHERE run_id = $1 AND status IN ('ready', 'working')",
            run_id,
        )

    async def mark_ended(self, run_id: str, seq: int) -> None:
        await self._pool.execute(
            "UPDATE run_steps SET ended_at = now() WHERE run_id = $1 AND seq = $2", run_id, seq
        )
