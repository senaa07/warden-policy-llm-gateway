"""Which runs a session user may see: their own, or any run for role `admin`."""

import asyncpg
from warden_common.errors import WardenError

from warden_api.web.sessions import SessionUser


def run_not_found() -> WardenError:
    """One error for a missing run and one the user may not see: no existence leak."""
    return WardenError("NOT_FOUND", "run not found", 404)


def is_final(run: asyncpg.Record) -> bool:
    """The run's end is recorded. `ended_at` alone is the firewall's stamp, written before the api
    stores the status. The firewall halts a run by its status alone; the api then stores the code
    in `error`, so a halted run without one is not finished yet."""
    status = run["status"]
    return status in ("completed", "failed") or (status == "halted" and run["error"] is not None)


async def visible_run(pool: asyncpg.Pool, user: SessionUser, run_id: str) -> asyncpg.Record | None:
    """The run row when `user` owns it or is an admin, else None (same for a missing run). One
    statement, so every column is of the same moment."""
    return await pool.fetchrow(
        "SELECT id, user_id, agent_id, status::text AS status, source, started_at, ended_at,"
        " error, result::text AS result, restricted_from,"
        # when the saved answer was made (the origin run's end); the origin run is never returned
        " (SELECT o.ended_at FROM runs o WHERE o.id = runs.cached_from) AS cached_at"
        " FROM runs WHERE id = $1 AND ($2 OR user_id = $3)",
        run_id,
        "admin" in user.roles,
        user.principal_id,
    )
