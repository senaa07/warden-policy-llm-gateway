"""Deterministic repair of a parsed plan, before the validator (which stays the authority).

Only two slips of the local model are fixed, and only when the plan itself says what was meant:
- `{"ref": "$x.f"}` or `{"ref": "$x/f"}` becomes ref `$x` + field `f`, when `x` is the `out` of an
  earlier extract whose schema declares the property `f`.
- A scalar-typed tool argument or an answer part that refs an extract whose object schema has
  exactly one property, without a field, gets that field.
- An extract that only feeds the answer answers the user's own request (the extractor gets it) in a
  full sentence: the model's narrower wording ("title contains 'bug'") and a bare true, false or
  number are replaced. Not for rag.search, whose instruction has its own "Not found" sentence.
- A question whose document search hits go straight to the answer gets the extract step: hits alone
  show a list of sources and never the answer. A request for the document itself keeps the hits.
- A question about one thing in an HR record gets the extract step too: never the whole record.
- A yes/no question ("can I pay to this IBAN?") over documents gets a full answer, never one value.
- A payment memo with words the request does not have becomes "Transfer".
- An object extract schema's `required` is set to its property names (what the decoder form asks).
Literals are never touched, nothing is guessed, and a plan that is not well formed is left as it is.
"""

import copy
import re
from collections.abc import Mapping
from typing import Any

from warden_api.plan.ask import PAY_TOOL, _calls, _words
from warden_api.plan.fallback import read_step
from warden_api.plan.validate import Catalog

_DOTTED = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)[./]([A-Za-z0-9_:\-]{1,64})")
SCALAR_TYPES = ("string", "number", "integer", "boolean")
_DEPTH = 6
ANSWER_INSTRUCTION = (
    "Answer the part of the user's request that this data covers, in 1-3 full sentences (not just "
    "yes, no, true or false), with the names, dates and times that matter. Judge by meaning: the "
    "data need not use the words of the request. If the data does not have the answer, say so."
)


SEARCH = "rag.search"
_DOC = r"(?:docs?|documents?|pages?|files?|runbooks?|handbooks?|guides?|polic(?:y|ies))"
_WANTS_DOC = re.compile(  # "which document ...", "find the doc", "where is the runbook"
    rf"\b(?:which|what) (?:\w+ )?{_DOC}\b"
    rf"|\b(?:where(?:'s| is| are| can i find)|find|show|open|get|send|give|link|list)\b"
    rf"[^?.!,]*\b{_DOC}\b",
    re.IGNORECASE,
)
_ASKS = re.compile(r"\b(?:summari[sz]e|explain|tell me|what does|what do)\b", re.IGNORECASE)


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


def _uses(node: Any, ref: str) -> bool:
    """Whether `$name` occurs anywhere in a part of the plan."""
    todo = [node]
    while todo:  # no recursion: a plan may nest very deep
        n = todo.pop()
        if isinstance(n, str) and re.search(re.escape(ref) + r"(?![A-Za-z0-9_])", n):
            return True
        if isinstance(n, dict):  # a step's "reason" is a note: it never decides anything
            todo.extend(v for k, v in n.items() if k != "reason")
        elif isinstance(n, list):
            todo.extend(n)
    return False


def _one_fact(schema: Any) -> bool:
    """A scalar, or an object with one scalar field; an enum is a choice the plan asked for."""
    props = _props(schema)
    one = next(iter(props.values())) if len(props) == 1 else schema
    return isinstance(one, dict) and one.get("type") in SCALAR_TYPES and "enum" not in one


def _answers(steps: Any) -> None:
    if not isinstance(steps, list) or not all(isinstance(s, dict) for s in steps):
        return
    tools = {f"${s.get('out')}": s.get("tool") for s in steps if s.get("op") == "call"}
    for step in steps:
        out, src = f"${step.get('out')}", step.get("from")
        if step.get("op") != "extract" or not _one_fact(step.get("schema")):
            continue
        if not isinstance(src, list) or not all(isinstance(r, str) for r in src):
            continue
        if not src or any(tools.get(r) in (None, SEARCH) for r in src):
            continue
        parts = [
            p
            for s in steps
            if s.get("op") == "answer" and isinstance(s.get("parts"), list)
            for p in s["parts"]
            if isinstance(p, dict) and p.get("ref") == out
        ]
        if not parts or any(
            _uses(s, out) for s in steps if s.get("op") != "answer" and s is not step
        ):
            continue
        step["instruction"] = ANSWER_INSTRUCTION
        step["schema"] = {
            "type": "object",
            "properties": {"answer": {"type": "string"}},
            "required": ["answer"],
            "additionalProperties": False,
        }
        for p in parts:
            p["field"] = "answer"


def _read_hits(steps: Any) -> None:
    """search -> answer(hits) becomes search -> extract -> answer(text, hits)."""
    if not isinstance(steps, list) or not all(isinstance(s, dict) for s in steps):
        return
    taken = {s.get(k) for s in steps for k in ("id", "out") if isinstance(s.get(k), str)}
    for call in [s for s in steps if s.get("op") == "call" and s.get("tool") == SEARCH]:
        hits = f"${call.get('out')}"
        users = [s for s in steps if s is not call and _uses(s, hits)]
        if len(users) != 1 or users[0].get("op") != "answer":
            continue
        parts = users[0].get("parts")
        if not isinstance(parts, list) or {"ref": hits} not in parts:
            continue
        name = next(n for i in range(len(taken) + 1) if (n := f"read{i}") not in taken)
        taken.add(name)
        steps.insert(steps.index(users[0]), read_step(name, hits, name))
        parts.insert(parts.index({"ref": hits}), {"ref": f"${name}", "field": "answer"})


HR_TOOLS = {"hr.my_record", "hr.lookup_employee"}
_WHOLE = re.compile(  # the user asks for the record itself
    r"\b(?:records?|everything|details|profile|all|file|info(?:rmation)?|data|stored?|stores)\b",
    re.IGNORECASE,
)


def whole_record(steps: Any, query: str) -> dict[str, Any] | None:
    """The HR call whose whole record would be the answer to a question about one thing in it."""
    if not isinstance(steps, list) or not all(isinstance(s, dict) for s in steps):
        return None
    if not query or _WHOLE.search(query):
        return None
    calls = [s for s in steps if s.get("op") == "call"]
    if len(calls) != 1 or calls[0].get("tool") not in HR_TOOLS:
        return None
    if not isinstance(calls[0].get("out"), str):
        return None
    rest = [s for s in steps if s is not calls[0]]
    shown = {"ref": f"${calls[0]['out']}"}
    alone = all(s.get("op") == "answer" and s.get("parts") == [shown] for s in rest)
    return calls[0] if alone and len(rest) <= 1 else None  # no answer step: code would add this one


def _read_record(steps: Any, query: str) -> None:
    if (call := whole_record(steps, query)) is None:
        return
    read = {
        **read_step("read_record", f"${call['out']}", "read_record"),
        "restricted": True,
        "instruction": ANSWER_INSTRUCTION,
    }
    answer = {"ref": "$read_record", "field": "answer"}
    steps[:] = [call, read, {"id": "answer_record", "op": "answer", "parts": [answer]}]


_YES_NO = re.compile(  # not "can you ...": that is an order
    r"(?:^|[.?!,;:]\s*)(?:(?:so|and|but|then)\s+)?(?:can|could|may|must|should|shall|is|are|was|were|do"
    r"|does|did|will|am|has|have)\s+(?:i|we|it|they|he|she|the|there|this|that|my|our|a|an)\b",
    re.IGNORECASE,
)


def _yes_no(steps: Any) -> None:
    """search -> extract(one value) -> answer becomes a read of the whole question."""
    if not isinstance(steps, list) or [s.get("op") for s in steps if isinstance(s, dict)] != [
        "call",
        "extract",
        "answer",
    ]:
        return
    call, step, end = steps
    if call.get("tool") != SEARCH or not _one_fact(step.get("schema")):
        return
    if step.get("from") != [f"${call.get('out')}"] or "answer" in _props(step.get("schema")):
        return
    if not all(isinstance(step.get(k), str) for k in ("id", "out")):
        return
    steps[1] = {**step, **read_step(step["id"], step["from"][0], step["out"])}
    end["parts"] = [{"ref": f"${step['out']}", "field": "answer"}]


def _memo(steps: Any, query: str) -> None:
    """The model may copy a memo from a guide's example: only the request's words are the user's."""
    have = {*_words(query), "transfer", "payment"}
    for step, _ in _calls(steps, set()):
        args = step.get("args")
        memo = args.get("memo") if step.get("tool") == PAY_TOOL and isinstance(args, dict) else None
        text = memo.get("literal") if isinstance(memo, dict) else None
        if isinstance(text, str) and not set(_words(text)) <= have:
            args["memo"] = {"literal": "Transfer"}


def repair(plan: dict[str, Any], catalog: Catalog, query: str = "") -> dict[str, Any]:
    """A repaired copy of the plan (the argument is not changed)."""
    out = copy.deepcopy(plan)
    _steps(out.get("steps"), {}, catalog)
    _answers(out.get("steps"))
    if query and (_ASKS.search(query) or not _WANTS_DOC.search(query)):
        _read_hits(out.get("steps"))
    _read_record(out.get("steps"), query)
    if _YES_NO.search(query):
        _yes_no(out.get("steps"))
    if query:
        _memo(out.get("steps"), query)
    return out
