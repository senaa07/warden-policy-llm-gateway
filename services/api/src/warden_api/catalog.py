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
       d.tool_name, d.description, d.input_schema, d.risk::text AS risk,
       d.annotation
FROM tool_definitions d
WHERE d.status = 'approved'
ORDER BY d.tool_name, d.version DESC
"""


def _output_fields(annotation: Any) -> tuple[frozenset[str], frozenset[str]]:
    """The declared and the forbidden output fields of a tool annotation (the firewall's JSON, with
    its Go field names). Nothing listed: two empty sets."""
    if isinstance(annotation, str):
        annotation = json.loads(annotation)
    try:
        items = dict(annotation["tool"]["Output"]["Fields"]).items()
    except (KeyError, TypeError, ValueError):
        return frozenset(), frozenset()
    forbidden = {k.removeprefix("[*].") for k, v in items if v.get("Forbidden")}
    declared = {k.removeprefix("[*].") for k, _ in items} - forbidden
    return frozenset(declared), frozenset(forbidden)


def catalog_from_rows(rows: list[dict[str, Any]] | list[asyncpg.Record]) -> Catalog:
    tools: dict[str, CatalogTool] = {}
    for row in rows:
        schema = row["input_schema"]
        if isinstance(schema, str):
            schema = json.loads(schema)
        if not isinstance(schema, dict):
            raise WardenError("CATALOG_INVALID", "a pinned input schema is not an object", 500)
        name = str(row["tool_name"])
        fields, forbidden = _output_fields(row.get("annotation"))
        tools[name] = CatalogTool(
            name, str(row["description"]), schema, str(row["risk"]), fields, forbidden
        )
    return Catalog(tools)


async def load_catalog(pool: asyncpg.Pool | asyncpg.Connection) -> Catalog:
    return catalog_from_rows(await pool.fetch(_SQL))
