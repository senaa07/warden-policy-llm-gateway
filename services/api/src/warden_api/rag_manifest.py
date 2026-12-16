"""The `rag.search` result manifest: a JSON list of {value_id, title, uri}, one entry per chunk.

The firewall stores one value per chunk (with the chunk's own labels) and a manifest value whose
parents are those chunk values. Only the manifest's shape is parsed here; chunk text is always
fetched through the reader-checked content path by value id.
"""

import json
from typing import Any

_KEYS = {"value_id", "title", "uri"}


def parse_manifest(text: str) -> list[dict[str, str]] | None:
    """The manifest items, or None when `text` is not a non-empty manifest (fail closed)."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, list) or not data:
        return None
    out: list[dict[str, str]] = []
    for item in data:
        if (
            not isinstance(item, dict)
            or set(item) != _KEYS
            or not all(isinstance(v, str) for v in item.values())
        ):
            return None
        out.append({k: item[k] for k in sorted(_KEYS)})
    return out


def chunk_values_of(text: str, parents: Any) -> list[dict[str, str]] | None:
    """The manifest items of a value, only when every chunk value is a lineage parent of it (the
    firewall sets parents, so a tool output that merely looks like a manifest is not one)."""
    items = parse_manifest(text)
    if items is None or not isinstance(parents, list):
        return None
    if not {i["value_id"] for i in items} <= {str(p) for p in parents}:
        return None
    return items
