"""Allowlisted subset of JSON Schema for planner-written extract schemas (defense in depth).

The planner fixes the shape of what the quarantined extractor may return, but the schema also
reaches the gateway (structured output) and a validator, so it is restricted to plain data shapes:
no refs, no regexes, no combinators. One function, used by the plan validator and the extractor.
Messages are structural: they carry the keyword when it looks like one, never planner text.
"""

import json
import re
from typing import Any

ALLOWED_KEYWORDS = frozenset(
    {
        "type",
        "properties",
        "required",
        "additionalProperties",
        "enum",
        "const",
        "items",
        "minItems",
        "maxItems",
        "minLength",
        "maxLength",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "format",
        "description",
        "title",
    }
)
MAX_BYTES = 4096
MAX_DEPTH = 4  # schema nodes nested through properties/items; the root is depth 1
_KEYWORDISH = re.compile(r"\A[$A-Za-z]{1,32}\Z")
_COUNTS = {"minItems", "maxItems", "minLength", "maxLength"}
_NUMBERS = {"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"}
_STRINGS = {"format", "description", "title"}


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_num(v: Any) -> bool:
    return isinstance(v, int | float) and not isinstance(v, bool)


def _node(node: Any, depth: int, path: str) -> str | None:
    if depth > MAX_DEPTH:
        return f"extract schema nests deeper than {MAX_DEPTH}"
    if not isinstance(node, dict):
        return f"extract schema node at {path or '/'} is not an object"
    for key, val in node.items():
        if key not in ALLOWED_KEYWORDS:
            shown = key if isinstance(key, str) and _KEYWORDISH.match(key) else "<other>"
            return f"extract schema keyword '{shown}' is not allowed at {path or '/'}"
        bad = f"extract schema keyword '{key}' has an invalid value at {path or '/'}"
        if key == "properties":
            if not isinstance(val, dict):
                return bad
            for sub in val.values():
                if (p := _node(sub, depth + 1, f"{path}/properties/*")) is not None:
                    return p
        elif key == "items":
            if (p := _node(val, depth + 1, f"{path}/items")) is not None:
                return p
        elif key == "additionalProperties":
            if not isinstance(val, bool):
                return bad
        elif key == "required":
            if not (isinstance(val, list) and all(isinstance(v, str) for v in val)):
                return bad
        elif key == "type":
            ok = isinstance(val, str) or (
                isinstance(val, list) and all(isinstance(v, str) for v in val)
            )
            if not ok:
                return bad
        elif key == "enum":
            if not isinstance(val, list):
                return bad
        elif (
            (key in _COUNTS and not (_is_int(val) and val >= 0))
            or (key in _NUMBERS and not _is_num(val))
            or (key in _STRINGS and not isinstance(val, str))
        ):
            return bad
    return None


def schema_problem(schema: Any) -> str | None:
    """Why `schema` is outside the allowed subset, or None when it is acceptable."""
    try:
        size = len(json.dumps(schema, ensure_ascii=False).encode("utf-8"))
    except (TypeError, ValueError):
        return "extract schema is not JSON data"
    if size > MAX_BYTES:
        return f"extract schema is larger than {MAX_BYTES} bytes"
    return _node(schema, 1, "")
