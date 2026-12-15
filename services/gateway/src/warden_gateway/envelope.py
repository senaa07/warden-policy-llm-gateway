"""JSON envelope so a tool-less Claude can still express tool calls.

Claude never gets real tools. Tool schemas are described in the prompt and the model must
answer with `{"tool_calls": [...]}` or `{"content": "..."}`, validated here (fail closed).
"""

import json
import re
import uuid
from typing import Any, TypedDict

import jsonschema


class EnvelopeError(ValueError):
    pass


class ToolCall(TypedDict):
    id: str
    name: str
    arguments: dict[str, Any]


class ParsedReply(TypedDict):
    content: str | None
    tool_calls: list[ToolCall]


_FENCE = re.compile(r"^\s*```(?:json)?\s*\n?(.*?)\n?```\s*$", re.DOTALL)


def render_tools_prompt(tools: list[dict[str, Any]]) -> str:
    return (
        "\n\nYou have NO tools of your own. The functions below can be requested by the caller.\n"
        f"Tool schemas (OpenAI format):\n{json.dumps(tools, indent=2)}\n\n"
        "Answer ONLY with a single JSON object, no other text, in exactly one of two forms:\n"
        '{"tool_calls":[{"name": <string>, "arguments": <object>}]}\n'
        "or\n"
        '{"content": <string>}'
    )


def _schemas(tools: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for t in tools:
        fn = t.get("function", t)
        out[fn["name"]] = fn.get("parameters") or {"type": "object"}
    return out


def parse_envelope(text: str, tools: list[dict[str, Any]]) -> ParsedReply:
    m = _FENCE.match(text)
    raw = m.group(1) if m else text
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError as e:
        raise EnvelopeError(f"not JSON: {e}") from e
    if not isinstance(obj, dict) or ("content" in obj) == ("tool_calls" in obj):
        raise EnvelopeError("exactly one of 'content' or 'tool_calls' is required")
    if "content" in obj:
        if not isinstance(obj["content"], str):
            raise EnvelopeError("content must be a string")
        return {"content": obj["content"], "tool_calls": []}
    calls = obj["tool_calls"]
    if not isinstance(calls, list):
        raise EnvelopeError("tool_calls must be a list")
    schemas = _schemas(tools)
    parsed: list[ToolCall] = []
    for c in calls:
        if not isinstance(c, dict) or c.get("name") not in schemas:
            raise EnvelopeError(f"unknown tool: {c.get('name') if isinstance(c, dict) else c!r}")
        args = c.get("arguments", {})
        if not isinstance(args, dict):
            raise EnvelopeError("arguments must be an object")
        try:
            jsonschema.validate(args, schemas[c["name"]])
        except jsonschema.ValidationError as e:
            raise EnvelopeError(f"arguments invalid for {c['name']}: {e.message}") from e
        parsed.append({"id": f"call_{uuid.uuid4().hex[:24]}", "name": c["name"], "arguments": args})
    return {"content": None, "tool_calls": parsed}
