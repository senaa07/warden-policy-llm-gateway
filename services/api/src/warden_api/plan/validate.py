"""Plan validation (FR-04, design 7.3): everything checked before any step runs.

Pure and offline: no DB, no network. `validate` returns every problem found, or an empty list when
the plan is acceptable. Messages are structural only (keywords, op names, counts): plans may carry
user text in literals, so no literal value is ever echoed in a message or a path.

Semantics fixed here (the executor must agree):
- Refs are `$name`; `name` is the `out` of an earlier `call`/`extract`, or the `as` variable of an
  enclosing `for_each`. A ref must be bound by an earlier step (REF_UNDEFINED otherwise).
- Names bound inside a `for_each` body or an `if_enum` case are visible only inside it.
- Every `out` and `as` name is unique across the whole plan, nested steps included
  (DUPLICATE_OUT). Step ids must be unique too (reported as SCHEMA).
- Step budget: `call`, `extract` and `answer` cost 1; `for_each` and `if_enum` are control nodes
  that cost 0 themselves. `for_each` costs `max` x its body, `if_enum` costs its most expensive
  case (only one case runs). The total must be <= max_steps (TOO_MANY_STEPS).
- Literals are data: `{"literal": {"ref": "$x"}}` is a dict value, never a ref (the schema makes
  the argument form unambiguous).
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from importlib import resources
from typing import Any

import jsonschema
from jsonschema.exceptions import best_match
from jsonschema.validators import validator_for

SCHEMA = "SCHEMA"
UNKNOWN_TOOL = "UNKNOWN_TOOL"
TOOL_NOT_IN_CAPABILITY = "TOOL_NOT_IN_CAPABILITY"
ARGS_INVALID = "ARGS_INVALID"
REF_UNDEFINED = "REF_UNDEFINED"
TOO_MANY_STEPS = "TOO_MANY_STEPS"
IF_ENUM_NOT_ENUM = "IF_ENUM_NOT_ENUM"
DUPLICATE_OUT = "DUPLICATE_OUT"


@dataclass(frozen=True)
class CatalogTool:
    """One approved tool as the planner sees it (a pinned `tool_definitions` row)."""

    name: str  # "server.mcp_tool"
    description: str  # pinned description
    input_schema: Mapping[str, Any]  # pinned input JSON schema
    risk: str  # low | medium | high | critical


@dataclass(frozen=True)
class Catalog:
    """The pinned catalog: approved tool definitions only, keyed by `server.mcp_tool`.

    This is the interface Task 3 consumes: it builds one from `tool_definitions` rows
    (status approved) and shows the same entries to the planner.
    """

    tools: Mapping[str, CatalogTool] = field(default_factory=dict)

    def get(self, name: str) -> CatalogTool | None:
        return self.tools.get(name)


@dataclass(frozen=True)
class ValidationError:
    code: str
    path: str  # JSON pointer into the plan, e.g. /steps/1/args/to
    message: str  # structural only, never echoes literal values


_PLAN_SCHEMA: dict[str, Any] = json.loads(
    resources.files("warden_api.plan").joinpath("schema.json").read_text("utf-8")
)
_PLAN_VALIDATOR = jsonschema.Draft202012Validator(_PLAN_SCHEMA)


def _ptr(*parts: str | int) -> str:
    return "".join("/" + str(p).replace("~", "~0").replace("/", "~1") for p in parts)


def _sub(base: str, *parts: str | int) -> str:
    """Append tokens to an already-escaped base pointer."""
    return base + _ptr(*parts)


@dataclass
class _Bound:
    kind: str  # call | extract | loop
    schema: Mapping[str, Any] | None = None  # extract output schema


def _has_remote_ref(node: Any) -> bool:
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and not ref.startswith("#"):
            return True
        return any(_has_remote_ref(v) for v in node.values())
    if isinstance(node, list):
        return any(_has_remote_ref(v) for v in node)
    return False


def _schema_errors(plan: Any) -> list[ValidationError]:
    out: list[ValidationError] = []
    try:
        errors = sorted(_PLAN_VALIDATOR.iter_errors(plan), key=lambda e: list(map(str, e.path)))
    except RecursionError:
        return [ValidationError(SCHEMA, "", "plan nesting too deep")]
    for err in errors:
        leaf = (best_match(err.context) if err.context else None) or err
        out.append(
            ValidationError(
                SCHEMA,
                _ptr(*leaf.absolute_path),
                f"plan does not match the schema (keyword: {leaf.validator})",
            )
        )
    return out


def _is_object_schema(schema: Mapping[str, Any]) -> bool | None:
    """True/False when the schema declares its type, None when it does not say."""
    t = schema.get("type")
    if t is None:
        return True if "properties" in schema else None
    return t == "object" or (isinstance(t, list) and "object" in t)


class _Validator:
    def __init__(self, catalog: Catalog, capability_tools: set[str], max_steps: int) -> None:
        self.catalog = catalog
        self.capability = capability_tools
        self.max_steps = max_steps
        self.errors: list[ValidationError] = []
        self.names: set[str] = set()
        self.ids: set[str] = set()

    def err(self, code: str, path: str, message: str) -> None:
        self.errors.append(ValidationError(code, path, message))

    # -- bindings and refs -------------------------------------------------------------------

    def bind(self, name: str, bound: _Bound, scope: dict[str, _Bound], path: str) -> None:
        if name in self.names:
            self.err(DUPLICATE_OUT, path, "name is already bound by another step")
        self.names.add(name)
        scope[name] = bound

    def lookup(self, ref: str, scope: dict[str, _Bound], path: str) -> _Bound | None:
        bound = scope.get(ref[1:])
        if bound is None:
            self.err(REF_UNDEFINED, path, "ref is not bound by an earlier step in scope")
        return bound

    def check_value(self, val: Mapping[str, Any], scope: dict[str, _Bound], path: str) -> None:
        """Static checks for a `{ref}` / `{ref, field}` value (a `{literal}` needs none).

        Refs cannot be type-checked statically. We check that the ref is bound and, for `field`,
        that it is a field that can exist: a `call` or loop-variable result has unknown shape
        (accepted); an `extract` result must have an object schema that declares the field when
        it lists `properties`. Field problems are ARGS_INVALID.
        """
        if "ref" not in val:
            return
        bound = self.lookup(val["ref"], scope, _sub(path, "ref"))
        if bound is None or "field" not in val or bound.kind != "extract" or bound.schema is None:
            return
        is_obj = _is_object_schema(bound.schema)
        props = bound.schema.get("properties")
        if is_obj is False or (isinstance(props, dict) and val["field"] not in props):
            self.err(ARGS_INVALID, _sub(path, "field"), "field does not exist in extract schema")

    # -- steps -------------------------------------------------------------------------------

    def steps(self, steps: list[dict[str, Any]], scope: dict[str, _Bound], path: str) -> int:
        cost = 0
        for i, step in enumerate(steps):
            cost += self.step(step, scope, _sub(path, i))
        return cost

    def step(self, step: dict[str, Any], scope: dict[str, _Bound], path: str) -> int:
        sid = step["id"]
        if sid in self.ids:
            self.err(SCHEMA, _sub(path, "id"), "step id is not unique")
        self.ids.add(sid)
        op = step["op"]
        if op == "call":
            self.call(step, scope, path)
            return 1
        if op == "extract":
            self.extract(step, scope, path)
            return 1
        if op == "for_each":
            return self.for_each(step, scope, path)
        if op == "if_enum":
            return self.if_enum(step, scope, path)
        for i, part in enumerate(step["parts"]):  # answer
            self.check_value(part, scope, _sub(path, "parts", i))
        return 1

    def call(self, step: dict[str, Any], scope: dict[str, _Bound], path: str) -> None:
        args: dict[str, Any] = step["args"]
        for name, val in args.items():
            self.check_value(val, scope, _sub(path, "args", name))
        tool = self.catalog.get(step["tool"])
        if tool is None:
            self.err(UNKNOWN_TOOL, _sub(path, "tool"), "tool is not in the approved catalog")
        else:
            if step["tool"] not in self.capability:
                self.err(
                    TOOL_NOT_IN_CAPABILITY, _sub(path, "tool"), "tool is not in the capability"
                )
            self.check_args(tool, args, path)
        self.bind(step["out"], _Bound("call"), scope, _sub(path, "out"))

    def check_args(self, tool: CatalogTool, args: dict[str, Any], path: str) -> None:
        """Literals are validated against the pinned input schema. Ref-supplied properties are
        unknowable, so top-level `required` is checked by name instead, and a ref can only be
        rejected when the schema forbids its property name. A top-level combinator that needs a
        ref-supplied property may therefore be rejected (fail closed)."""
        schema = tool.input_schema
        literals = {k: v["literal"] for k, v in args.items() if "literal" in v}
        validator = validator_for(schema)(schema)
        seen: set[tuple[str, str]] = set()
        for e in validator.iter_errors(literals):
            if not e.path and e.validator == "required":
                continue
            where = _sub(path, "args", e.path[0], "literal") if e.path else _sub(path, "args")
            if (where, str(e.validator)) not in seen:
                seen.add((where, str(e.validator)))
                self.err(
                    ARGS_INVALID,
                    where,
                    f"argument does not satisfy the pinned input schema (keyword: {e.validator})",
                )
        for req in schema.get("required", []):
            if req not in args:
                self.err(ARGS_INVALID, _sub(path, "args"), "a required argument is missing")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for name, val in args.items():
                if "ref" in val and name not in props:
                    self.err(ARGS_INVALID, _sub(path, "args", name), "argument is not allowed")

    def extract(self, step: dict[str, Any], scope: dict[str, _Bound], path: str) -> None:
        for i, ref in enumerate(step["from"]):
            self.lookup(ref, scope, _sub(path, "from", i))
        schema = step["schema"]
        try:
            jsonschema.Draft202012Validator.check_schema(schema)
            ok = not _has_remote_ref(schema)
        except jsonschema.SchemaError:
            ok = False
        if not ok:
            self.err(SCHEMA, _sub(path, "schema"), "extract schema is not a valid local schema")
        self.bind(step["out"], _Bound("extract", schema), scope, _sub(path, "out"))

    def for_each(self, step: dict[str, Any], scope: dict[str, _Bound], path: str) -> int:
        self.lookup(step["over"], scope, _sub(path, "over"))
        inner = dict(scope)
        self.bind(step["as"], _Bound("loop"), inner, _sub(path, "as"))
        return int(step["max"]) * self.steps(step["body"], inner, _sub(path, "body"))

    def if_enum(self, step: dict[str, Any], scope: dict[str, _Bound], path: str) -> int:
        bound = self.lookup(step["value"], scope, _sub(path, "value"))
        if bound is not None and not (
            bound.kind == "extract" and bound.schema is not None and "enum" in bound.schema
        ):
            self.err(
                IF_ENUM_NOT_ENUM,
                _sub(path, "value"),
                "value must come from an extract with an enum schema",
            )
        worst = 0
        for label, body in step["cases"].items():
            worst = max(worst, self.steps(body, dict(scope), _sub(path, "cases", label)))
        return worst


def validate(
    plan: dict[str, Any], catalog: Catalog, capability_tools: set[str], max_steps: int = 20
) -> list[ValidationError]:
    """Validate a plan; an empty list means it may run. Never raises on a malformed plan."""
    errors = _schema_errors(plan)
    if errors:
        return errors  # semantic checks assume a well-formed plan
    v = _Validator(catalog, capability_tools, max_steps)
    try:
        total = v.steps(plan["steps"], {}, "/steps")
    except RecursionError:
        return [ValidationError(SCHEMA, "", "plan nesting too deep")]
    if total > max_steps:
        v.err(TOO_MANY_STEPS, "/steps", f"expanded step count {total} exceeds limit {max_steps}")
    return v.errors
