"""Deterministic repair of a parsed plan, before the validator (which stays the authority).

Only two slips of the local model are fixed, and only when the plan itself says what was meant:
- `{"ref": "$x.f"}` or `{"ref": "$x/f"}` becomes ref `$x` + field `f`, when `x` is the `out` of an
  earlier extract whose schema declares the property `f`.
- A scalar-typed tool argument or an answer part that refs an extract whose object schema has
  exactly one property, without a field, gets that field.
- An object extract schema's `required` is set to its property names (what the decoder form asks).
Literals are never touched, nothing is guessed, and a plan that is not well formed is left as it is.
"""

import copy
import re
from collections.abc import Mapping
from typing import Any

from warden_api.plan.validate import Catalog

_DOTTED = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)[./]([A-Za-z0-9_:\-]{1,64})")
SCALAR_TYPES = ("string", "number", "integer", "boolean")
_DEPTH = 6


def _props(schema: Any) -> dict[str, Any]:
    """The declared properties of an object schema (empty for anything else)."""
    if isinstance(schema, dict) and schema.get("type", "object") == "object":
        props = schema.get("properties")
        if isinstance(props, dict):
            return props
    return {}


def _required(node: Any, depth: int = 0) -> None:
    if not isinstance(node, dict) or depth > _DEPTH:
        return
    props = node.get("properties")
    if isinstance(props, dict) and node.get("type") == "object" and props:
        if not node.get("required"):
            node["required"] = list(props)
        for sub in props.values():
            _required(sub, depth + 1)
    _required(node.get("items"), depth + 1)


def _value(val: Any, scope: Mapping[str, Any], scalar: bool) -> None:
    ref = val.get("ref") if isinstance(val, dict) else None
    if not isinstance(ref, str) or "field" in val:
        return
    if (m := _DOTTED.fullmatch(ref)) and m[2] in _props(scope.get(m[1])):
        val["ref"], val["field"] = f"${m[1]}", m[2]
    elif scalar and ref[1:] in scope and len(props := _props(scope[ref[1:]])) == 1:
        val["field"] = next(iter(props))


def _steps(steps: Any, scope: dict[str, Any], catalog: Catalog, depth: int = 0) -> None:
    if not isinstance(steps, list) or depth > _DEPTH:
        return
    for step in steps:
        if not isinstance(step, dict):
            continue
        op, out = step.get("op"), step.get("out")
        if op == "call" and isinstance(step.get("args"), dict):
            tool = catalog.get(step["tool"]) if isinstance(step.get("tool"), str) else None
            decl = tool.input_schema.get("properties") if tool else None
            for name, val in step["args"].items():
                p = decl.get(name) if isinstance(decl, dict) else None
                _value(val, scope, isinstance(p, dict) and p.get("type") in SCALAR_TYPES)
        elif op == "answer" and isinstance(step.get("parts"), list):
            for part in step["parts"]:
                _value(part, scope, True)
        elif op == "for_each":
            _steps(step.get("body"), dict(scope), catalog, depth + 1)
        elif op == "if_enum" and isinstance(step.get("cases"), dict):
            for body in step["cases"].values():
                _steps(body, dict(scope), catalog, depth + 1)
        if isinstance(out, str):
            if op == "extract" and isinstance(step.get("schema"), dict):
                _required(step["schema"])
                scope[out] = step["schema"]
            else:
                scope.pop(out, None)  # a later call of the same name hides the extract


def repair(plan: dict[str, Any], catalog: Catalog) -> dict[str, Any]:
    """A repaired copy of the plan (the argument is not changed)."""
    out = copy.deepcopy(plan)
    _steps(out.get("steps"), {}, catalog)
    return out
