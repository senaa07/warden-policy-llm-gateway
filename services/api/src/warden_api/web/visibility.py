"""Which runs a session user may see: their own, or any run for role `admin`."""

import asyncpg
from warden_common.errors import WardenError

from warden_api.web.sessions import SessionUser


def run_not_found() -> WardenError:
    """One error for a missing run and one the user may not see: no existence leak."""
    return WardenError("NOT_FOUND", "run not found", 404)


async def visible_run(pool: asyncpg.Pool, user: SessionUser, run_id: str) -> asyncpg.Record | None:
    """The run row when `user` owns it or is an admin, else None (same for a missing run)."""
    return await pool.fetchrow(
        "SELECT id, user_id, agent_id, status::text AS status, source, started_at, ended_at "
        "FROM runs WHERE id = $1 AND ($2 OR user_id = $3)",
        run_id,
        "admin" in user.roles,
        user.principal_id,
    )
