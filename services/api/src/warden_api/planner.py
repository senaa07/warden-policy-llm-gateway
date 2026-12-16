"""The planner (design 7.2): turns the trusted query into a JSON plan.

It sees only: the system prompt, the trusted user query, the pinned catalog (approved tools), the
value table (system-generated metadata) and `code` + `safe_message` of blocked steps. It must never
read value content: importing `warden_api.content` (or httpx) here is a ruff error (TID251), and a
unit test checks it.
"""

import json
import os
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

from warden_common.errors import WardenError

from warden_api.firewall_client import ValueMeta
from warden_api.gateway_chat import Transport, complete
from warden_api.plan.validate import Catalog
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
retrieved content yourself. When a step was blocked, plan a safe alternative or answer without it."""


@dataclass(frozen=True)
class Blocked:
    """Feedback from a blocked step: the firewall's code and safe_message, nothing else."""

    code: str
    safe_message: str


def _catalog_text(catalog: Catalog) -> str:
    return "\n".join(
        f"- {t.name} (risk {t.risk}): {t.description}\n  input_schema: "
        f"{json.dumps(t.input_schema, sort_keys=True)}"
        for t in sorted(catalog.tools.values(), key=lambda t: t.name)
    )


def build_prompt(query: str, catalog: Catalog, table: str, feedback: list[Blocked]) -> str:
    parts = [f"User request:\n{query}", f"Tool catalog:\n{_catalog_text(catalog) or '(none)'}"]
    parts.append(f"Values available:\n{table or '(none)'}")
    if feedback:
        parts.append(
            "Blocked steps so far:\n" + "\n".join(f"- {b.code}: {b.safe_message}" for b in feedback)
        )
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
    feedback: list[Blocked],
    planner: Literal["claude", "local"],
    run_id: str | None = None,
    gateway_url: str | None = None,
    key: str | None = None,
    transport: Transport | None = None,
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
    metadata: dict[str, Any] = {"max_conf": MAX_CONF}
    if run_id:
        metadata["run_id"] = run_id
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": build_prompt(query, catalog, build_value_table(values), feedback),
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
        raw = await complete(base, key, model, messages, metadata, transport)
        if (out := _parse(raw)) is not None:
            return out
    raise WardenError("PLANNER_FAILED", "planner did not return a JSON plan", 502)
