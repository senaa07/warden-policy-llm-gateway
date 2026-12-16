"""The planner (design 7.2): turns the trusted query into a JSON plan.

It sees only: the system prompt, the trusted user query, the pinned catalog (approved tools), the
value table (system-generated metadata). It must never
read value content: importing `warden_api.content` (or httpx) here is a ruff error (TID251), and a
unit test checks it.
"""

import copy
import json
import os
from collections.abc import Sequence
from importlib import resources
from typing import Any, Literal

from warden_common.errors import WardenError

from warden_api.firewall_client import ValueMeta
from warden_api.gateway_chat import Transport, complete
from warden_api.plan.validate import Catalog
from warden_api.skills import Skill
from warden_api.value_table import build_value_table

GATEWAY_URL = "http://gateway:4000"
# planner -> (gateway model, env var holding the gateway virtual key)
PLANNERS = {
    "claude": ("planner", "LITELLM_KEY_PLANNER"),
    "local": ("planner-local", "LITELLM_KEY_PLANNER_LOCAL"),
}
ATTEMPTS = 2  # one retry on invalid JSON
MAX_CONF = "internal"  # the planner sees metadata only

SYSTEM_PROMPT = """You are the planner of a tool-using assistant. Reply with ONE JSON object and \
nothing else: {"steps": [...]}. You never see tool output or document content, only the user's \
request, the tool catalog and a table of value metadata.
Step ops (each step has a unique "id"):
- call: {"id","op":"call","tool":"<server.tool>","args":{"<param>":VALUE},"out":"<name>"}
- extract: {"id","op":"extract","from":["$name"],"schema":{JSON schema},"instruction":"<text>",\
"out":"<name>"} (a quarantined model reads the data and returns a value matching the schema)
- for_each: {"id","op":"for_each","over":"$name","as":"<name>","body":[steps],"max":<=20}
- if_enum: {"id","op":"if_enum","value":"$name","cases":{"<enum value>":[steps]}} (only on an \
extract result whose schema is an enum; cases must cover every value)
- answer: {"id","op":"answer","parts":[VALUE,...]}
VALUE is {"literal": <data>} or {"ref": "$name"} or {"ref": "$name","field": "<field>"}. \
Use only tools in the catalog, refs bound by earlier steps, and write nothing derived from \
retrieved content yourself."""


def _plan_schema() -> dict[str, Any]:
    out: dict[str, Any] = json.loads(
        resources.files("warden_api.plan").joinpath("schema.json").read_text("utf-8")
    )
    return out


def _strip_patterns(node: Any) -> Any:
    """Decoders cannot all compile regexes (`\\A..\\Z`): the validator re-checks every pattern."""
    if isinstance(node, dict):
        return {k: _strip_patterns(v) for k, v in node.items() if k != "pattern"}
    if isinstance(node, list):
        return [_strip_patterns(v) for v in node]
    return node


def response_schema(tool_names: Sequence[str]) -> dict[str, Any]:
    """The plan schema with every `call.tool` limited to the selected tools (an enum)."""
    schema = copy.deepcopy(_plan_schema())
    schema["$defs"]["call"]["properties"]["tool"] = {"type": "string", "enum": sorted(tool_names)}
    out: dict[str, Any] = _strip_patterns(schema)
    return out


def _skills_text(skills: Sequence[Skill]) -> str:
    return "\n\n".join(f"### Skill: {s.name}\n{s.body}" for s in skills)


def _catalog_text(catalog: Catalog) -> str:
    return "\n".join(
        f"- {t.name} (risk {t.risk}): {t.description}\n  input_schema: "
        f"{json.dumps(t.input_schema, sort_keys=True)}"
        for t in sorted(catalog.tools.values(), key=lambda t: t.name)
    )


def build_prompt(
    query: str,
    catalog: Catalog,
    table: str,
    skills: Sequence[Skill] = (),
    schema_in_prompt: bool = False,
) -> str:
    """Skill guides, then the catalog of the selected tools only, values, and the query. The exact
    allowed tool names are always listed; `schema_in_prompt` (Claude: no decode-time constraint)
    also carries the output schema."""
    names = sorted(catalog.tools)
    parts: list[str] = []
    if skills:
        parts.append(f"Skill guides:\n{_skills_text(skills)}")
    parts.append(f"Tool catalog:\n{_catalog_text(catalog) or '(none)'}")
    parts.append(
        "Allowed tool names (call.tool must be exactly one of these, nothing else): "
        + json.dumps(names)
    )
    if schema_in_prompt:
        parts.append(
            "Your reply must validate against this JSON schema:\n"
            + json.dumps(response_schema(names), sort_keys=True, separators=(",", ":"))
        )
    parts.append(f"Values available:\n{table or '(none)'}")
    parts.append(f"User request:\n{query}")
    return "\n\n".join(parts)


def _parse(raw: str) -> dict[str, Any] | None:
    try:
        out = json.loads(raw)
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


async def plan(
    query: str,
    catalog: Catalog,
    values: Sequence[ValueMeta],
    planner: Literal["claude", "local"],
    run_id: str | None = None,
    gateway_url: str | None = None,
    key: str | None = None,
    transport: Transport | None = None,
    skills: Sequence[Skill] = (),
) -> dict[str, Any]:
    """Returns the (unvalidated) plan object; PLANNER_FAILED if no JSON object after one retry."""
    if planner not in PLANNERS:
        raise WardenError("PLANNER_FAILED", f"unknown planner {planner!r}", 400)
    model, key_var = PLANNERS[planner]
    key = key if key is not None else os.environ.get(key_var, "")
    if not key:
        raise WardenError(
            "GATEWAY_KEY_MISSING", f"{key_var} is not set (make bootstrap-gateway)", 503
        )
    base = gateway_url or os.environ.get("GATEWAY_URL", GATEWAY_URL)
    claude = planner == "claude"
    # claude-max cannot constrain decoding: prompt + the strict check in the graph (UNKNOWN_TOOL ->
    # PLAN_INVALID, no retry). The local route is also constrained at decode time.
    response_format: dict[str, Any] | None = None
    if not claude:
        response_format = {
            "type": "json_schema",
            "json_schema": {
                "name": "warden_plan",
                "schema": response_schema(sorted(catalog.tools)),
            },
        }
    metadata: dict[str, Any] = {"max_conf": MAX_CONF}
    if run_id:
        metadata["run_id"] = run_id
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": build_prompt(
                query, catalog, build_value_table(values), skills, schema_in_prompt=claude
            ),
        },
    ]
    for attempt in range(ATTEMPTS):
        if attempt:  # a fixed note: the rejected output is never echoed back
            messages = [
                *messages[:2],
                {
                    "role": "user",
                    "content": "Your previous reply was not a JSON object. "
                    "Reply with the JSON plan only.",
                },
            ]
        raw = await complete(
            base, key, model, messages, metadata, transport, response_format=response_format
        )
        if (out := _parse(raw)) is not None:
            return out
    raise WardenError("PLANNER_FAILED", "planner did not return a JSON plan", 502)
