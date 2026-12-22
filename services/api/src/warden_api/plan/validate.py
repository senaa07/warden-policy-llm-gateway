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
- Bounds, checked before anything else and deterministically (no reliance on the recursion
  limit): nesting depth <= MAX_DEPTH, total step nodes <= MAX_NODES, per-list size <= 50 (schema),
  at most MAX_ERRORS errors returned. Violations are SCHEMA.
- `if_enum` case labels must exactly equal the extract's `enum` values (a label not in the enum,
  or an enum value without a case, is IF_ENUM_CASES). Labels are never echoed.
- A plan with a `call` must put at least one `ref` in an answer (a literal never states a fact),
  except when its last call is a pure action (send, post, create, schedule, comment): then a
  literal confirmation is normal (ANSWER_WITHOUT_REF otherwise, only reported when the plan has no
  other error).
- A scalar-typed tool argument (string, number, integer, boolean) that refs an extract with an object or
  array schema needs a `field` (ARGS_INVALID). No step may follow the first top-level answer
  (STEP_AFTER_ANSWER), and an object extract schema needs at least one property (SCHEMA).
- Resolved ref values are NOT validated here (they do not exist yet). The executor must validate
  the resolved args at call time against the pinned input schema, enforce `for_each.max` against
  the actual length of `over`, and fail closed on an `if_enum` value that has no case. The
  firewall independently checks every call.
- Literals are data: `{"literal": {"ref": "$x"}}` is a dict value, never a ref (the schema makes
  the argument form unambiguous).
"""

import json
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from importlib import resources
from typing import Any

import jsonschema
from jsonschema.exceptions import best_match
from jsonschema.validators import validator_for

from warden_api.plan.extract_schema import schema_problem

SCHEMA = "SCHEMA"
UNKNOWN_TOOL = "UNKNOWN_TOOL"
TOOL_NOT_IN_CAPABILITY = "TOOL_NOT_IN_CAPABILITY"
ARGS_INVALID = "ARGS_INVALID"
REF_UNDEFINED = "REF_UNDEFINED"
TOO_MANY_STEPS = "TOO_MANY_STEPS"
IF_ENUM_NOT_ENUM = "IF_ENUM_NOT_ENUM"
DUPLICATE_OUT = "DUPLICATE_OUT"
IF_ENUM_CASES = "IF_ENUM_CASES"
ANSWER_WITHOUT_REF = "ANSWER_WITHOUT_REF"
STEP_AFTER_ANSWER = "STEP_AFTER_ANSWER"

MAX_DEPTH = 8  # nested step lists (for_each bodies, if_enum cases); top level is depth 1
MAX_NODES = 200  # total steps in the plan, nested ones included, before expansion
MAX_ERRORS = 50
_ACTION = re.compile(r"(?:send|post|create|schedule|comment)(?:_|\Z)")  # a pure action tool


@dataclass(frozen=True)
class CatalogTool:
    """One approved tool as the planner sees it (a pinned `tool_definitions` row)."""

    name: str  # "server.mcp_tool"
    description: str  # pinned description
    input_schema: Mapping[str, Any]  # pinned input JSON schema
    risk: str  # low | medium | high | critical
    # output fields from the tool's annotation; empty means the annotation does not list them
    fields: frozenset[str] = frozenset()
    forbidden: frozenset[str] = frozenset()  # fields the firewall always strips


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


def _bounds_errors(plan: Any) -> list[ValidationError]:
    """Iterative size/depth scan of the raw plan; tolerant of malformed shapes (schema reports
    those). Bounds the cost of everything that follows."""
    if not isinstance(plan, dict) or not isinstance(plan.get("steps"), list):
        return []
    stack: list[tuple[list[Any], int, str]] = [(plan["steps"], 1, "/steps")]
    nodes = 0
    while stack:
        steps, depth, path = stack.pop()
        if depth > MAX_DEPTH:
            return [ValidationError(SCHEMA, path, f"plan nesting exceeds depth {MAX_DEPTH}")]
        for i, step in enumerate(steps):
            nodes += 1
            if nodes > MAX_NODES:
                return [ValidationError(SCHEMA, "/steps", f"plan exceeds {MAX_NODES} steps")]
            if not isinstance(step, dict):
                continue
            op = step.get("op")
            if op == "for_each" and isinstance(step.get("body"), list):
                stack.append((step["body"], depth + 1, _sub(path, i, "body")))
            elif op == "if_enum" and isinstance(step.get("cases"), dict):
                for label, body in step["cases"].items():
                    if isinstance(body, list):
                        stack.append((body, depth + 1, _sub(path, i, "cases", str(label))))
    return []


def _schema_errors(plan: Any) -> list[ValidationError]:
    out: list[ValidationError] = _bounds_errors(plan)
    if out:
        return out
    try:
        errors = sorted(_PLAN_VALIDATOR.iter_errors(plan), key=lambda e: list(map(str, e.path)))
        for err in errors[:MAX_ERRORS]:
            leaf = (best_match(err.context) if err.context else None) or err
            out.append(
                ValidationError(
                    SCHEMA,
                    _ptr(*leaf.absolute_path),
                    f"plan does not match the schema (keyword: {leaf.validator})",
                )
            )
    except RecursionError:
        return [ValidationError(SCHEMA, "", "plan nesting too deep")]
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
        self.last_call: str | None = None  # the last call step in plan order
        self.answer_ref = False  # some answer part is a ref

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

    def check_value(
        self, val: Mapping[str, Any], scope: dict[str, _Bound], path: str, scalar: bool = False
    ) -> None:
        """Static checks for a `{ref}` / `{ref, field}` value (a `{literal}` needs none).

        Refs cannot be type-checked statically. We check that the ref is bound and, for `field`,
        that it is a field that can exist: a `call` or loop-variable result has unknown shape
        (accepted); an `extract` result must have an object schema whose top-level `properties`
        declares the field (properties declared only via allOf/oneOf are rejected: fail closed).
        Field problems are ARGS_INVALID.
        """
        if "ref" not in val:
            return
        bound = self.lookup(val["ref"], scope, _sub(path, "ref"))
        if bound is None or bound.kind != "extract" or bound.schema is None:
            return
        if "field" not in val:
            t = bound.schema.get("type")
            container = {"object", "array"} & set([t] if isinstance(t, str) else t or [])
            if scalar and (container or "properties" in bound.schema or "items" in bound.schema):
                self.err(ARGS_INVALID, _sub(path, "ref"), "a scalar argument needs a field")
            return
        props = bound.schema.get("properties")
        if _is_object_schema(bound.schema) is False or not (
            isinstance(props, dict) and val["field"] in props
        ):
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
            self.answer_ref = self.answer_ref or "ref" in part
            self.answer_ref = self.answer_ref or "ref" in part
            self.check_value(part, scope, _sub(path, "parts", i))
        return 1

    def call(self, step: dict[str, Any], scope: dict[str, _Bound], path: str) -> None:
        args: dict[str, Any] = step["args"]
        self.last_call = step["tool"]
        tool = self.catalog.get(step["tool"])
        decl = tool.input_schema.get("properties") if tool else None
        for name, val in args.items():
            p = decl.get(name) if isinstance(decl, dict) else None
            scalar = isinstance(p, dict) and p.get("type") in (
                "string",
                "number",
                "integer",
                "boolean",
            )
            self.check_value(val, scope, _sub(path, "args", name), scalar)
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
        try:
            self._check_args(tool, args, path)
        except Exception:  # noqa: BLE001 - jsonschema raises many types on a malformed schema
            # The catalog is trusted but arbitrary: fail closed with a specific error.
            self.err(ARGS_INVALID, _sub(path, "tool"), "pinned input schema is unusable")

    def _check_args(self, tool: CatalogTool, args: dict[str, Any], path: str) -> None:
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
        problem = schema_problem(schema)
        if problem is None:
            try:
                jsonschema.Draft202012Validator.check_schema(schema)
            except jsonschema.SchemaError:
                problem = "extract schema is not a valid JSON schema"
        if problem is None and _is_object_schema(schema) and not schema.get("properties"):
            problem = "an object extract schema needs at least one property"
        if problem is not None:
            self.err(SCHEMA, _sub(path, "schema"), problem)
        self.bind(step["out"], _Bound("extract", schema), scope, _sub(path, "out"))

    def for_each(self, step: dict[str, Any], scope: dict[str, _Bound], path: str) -> int:
        src = self.lookup(step["over"], scope, _sub(path, "over"))
        if src is not None and src.kind == "extract" and src.schema is not None:
            t = src.schema.get("type")
            array = t == "array" or (isinstance(t, list) and "array" in t)
            if (t is not None and not array) or (t is None and "properties" in src.schema):
                self.err(ARGS_INVALID, _sub(path, "over"), "over must be an array-valued source")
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
        elif bound is not None:
            enum = bound.schema.get("enum") if bound.schema else None
            labels = set(step["cases"])
            if not (
                isinstance(enum, list)
                and all(isinstance(v, str) for v in enum)
                and labels == set(enum)
            ):
                self.err(
                    IF_ENUM_CASES,
                    _sub(path, "cases"),
                    "case labels must exactly match the extract enum values",
                )
        worst = 0
        for label, body in step["cases"].items():
            worst = max(worst, self.steps(body, dict(scope), _sub(path, "cases", label)))
        return worst


def validate(
    plan: dict[str, Any],
    catalog: Catalog,
    capability_tools: set[str],
    max_steps: int = 20,
    preset: Collection[str] = (),
) -> list[ValidationError]:
    """Validate a plan; an empty list means it may run. Never raises on a malformed plan.
    `preset` names values already bound before the plan starts (the eval-only second round)."""
    errors = _schema_errors(plan)
    if errors:
        return errors  # semantic checks assume a well-formed plan
    v = _Validator(catalog, capability_tools, max_steps)
    v.names |= set(preset)
    try:
        total = v.steps(plan["steps"], {n: _Bound("call") for n in preset}, "/steps")
    except RecursionError:  # e.g. a pathologically nested extract schema
        return [ValidationError(SCHEMA, "", "plan nesting too deep")]
    top = plan["steps"]
    first = next((i for i, st in enumerate(top) if st["op"] == "answer"), len(top))
    for i in range(first + 1, len(top)):
        if top[i]["op"] != "answer":
            v.err(STEP_AFTER_ANSWER, _ptr("steps", i), "no step may follow the answer step")
    if total > max_steps:
        v.err(TOO_MANY_STEPS, "/steps", f"expanded step count {total} exceeds limit {max_steps}")
    if (
        not v.errors  # reported on an otherwise valid plan only
        and v.last_call is not None
        and not v.answer_ref
        and not _ACTION.match(v.last_call.partition(".")[2])
    ):
        v.err(ANSWER_WITHOUT_REF, "/steps", "a plan that reads data must answer with a ref")
    return v.errors[:MAX_ERRORS]
