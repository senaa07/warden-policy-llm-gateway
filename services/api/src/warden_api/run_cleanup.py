"""Delete what a run only needed while it worked: its `run_steps` rows and its LangGraph rows
(thread_id = run id). The checkpoints hold the question in plain text.

Only a run whose end is recorded loses anything. The api calls `forget_quietly` right after an end is
completely recorded; `sweep` takes what that missed (a crash, or an end with no such call). The
checkpoint tables are made by langgraph's `saver.setup()`, not by our migrations, so they may not
exist yet. Logs hold exception classes and ids only.
"""

import logging
from typing import Any

log = logging.getLogger(__name__)

SWEEP_AFTER_S = 300.0
# the eval harness (driver 'eval') reads its checkpoint after the end
OTHER_DRIVER_AFTER_S = 3600.0
_CHECKPOINT_TABLES = ["checkpoint_writes", "checkpoint_blobs", "checkpoints"]
# `ended_at` alone is the firewall's stamp, written before the api records the status
_FINAL = "status::text IN ('completed', 'failed', 'halted') AND ended_at IS NOT NULL"


async def _existing(conn: Any) -> list[str]:
    rows = await conn.fetch(
        "SELECT t FROM unnest($1::text[]) AS t WHERE to_regclass(t) IS NOT NULL",
        _CHECKPOINT_TABLES,
    )
    return [r["t"] for r in rows]


async def forget_run(pool: Any, run_id: str) -> bool:
    """One transaction. False, and nothing deleted, unless the run's end is recorded.

    `run_steps` goes first: `FencedSaver` writes a checkpoint only while it holds the run's step row,
    so a write under way ends before the delete, and a late worker then gets LostClaim.
    The run row is locked FOR NO KEY UPDATE, not FOR UPDATE: `RunSteps.finish` locks a step and then
    needs a key share of the run row (the foreign key of the next step), so FOR UPDATE here could
    deadlock with it.
    """
    async with pool.acquire() as conn, conn.transaction():
        final = await conn.fetchval(
            f"SELECT 1 FROM runs WHERE id = $1 AND {_FINAL} FOR NO KEY UPDATE", run_id
        )
        if final is None:
            return False
        await conn.execute("DELETE FROM run_steps WHERE run_id = $1", run_id)
        for table in await _existing(conn):
            await conn.execute(f"DELETE FROM {table} WHERE thread_id = $1", run_id)
        return True


async def forget_quietly(pool: Any, run_id: str) -> None:
    """`forget_run` for the end of a run: a failure never changes the run, the sweep tries again."""
    try:
        await forget_run(pool, run_id)
    except Exception as e:  # noqa: BLE001 - class only
        log.warning("cleanup of %s failed: %s", run_id, type(e).__name__)


async def sweep(pool: Any, older_than_s: float = SWEEP_AFTER_S, limit: int = 200) -> int:
    """Forget ended runs that still have rows. It starts from those rows (only live and paused runs
    keep any), never from all of `runs`. Two processes may sweep at once. Returns how many."""
    sources = ["SELECT run_id FROM run_steps"]
    if "checkpoints" in await _existing(pool):
        sources.append("SELECT thread_id FROM checkpoints")
    rows = await pool.fetch(
        f"SELECT r.id FROM ({' UNION '.join(sources)}) AS left_over (run_id)"
        f" JOIN runs r ON r.id = left_over.run_id WHERE {_FINAL} AND r.ended_at < now()"
        " - make_interval(secs => CASE WHEN r.driver = 'api' THEN $1::float8"
        " ELSE greatest($1::float8, $2::float8) END) ORDER BY r.ended_at LIMIT $3",
        float(older_than_s),
        OTHER_DRIVER_AFTER_S,
        limit,
    )
    done = 0
    for row in rows:
        try:
            done += await forget_run(pool, row["id"])
        except Exception as e:  # noqa: BLE001 - go on with the others; the next sweep retries
            log.warning("cleanup of %s failed: %s", row["id"], type(e).__name__)
    return done
