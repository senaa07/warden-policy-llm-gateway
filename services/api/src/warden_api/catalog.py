"""Build the planner's pinned catalog from approved `tool_definitions` rows only."""

import json
from typing import Any

import asyncpg
from warden_common.errors import WardenError

from warden_api.plan.validate import Catalog, CatalogTool

# `tool_name` already is the firewall's pin key, `server.tool` (registry/reconcile.go).
# Latest approved version per tool; pending, quarantined and retired rows never appear, and the
# description and schema are the pinned copies, never anything fetched from a live server.
_SQL = """
SELECT DISTINCT ON (d.tool_name)
       d.tool_name, d.description, d.input_schema, d.risk::text AS risk
FROM tool_definitions d
WHERE d.status = 'approved'
ORDER BY d.tool_name, d.version DESC
"""


def catalog_from_rows(rows: list[dict[str, Any]] | list[asyncpg.Record]) -> Catalog:
    tools: dict[str, CatalogTool] = {}
    for row in rows:
        schema = row["input_schema"]
        if isinstance(schema, str):
            schema = json.loads(schema)
        if not isinstance(schema, dict):
            raise WardenError("CATALOG_INVALID", "a pinned input schema is not an object", 500)
        name = str(row["tool_name"])
        tools[name] = CatalogTool(name, str(row["description"]), schema, str(row["risk"]))
    return Catalog(tools)


async def load_catalog(pool: asyncpg.Pool | asyncpg.Connection) -> Catalog:
    return catalog_from_rows(await pool.fetch(_SQL))
