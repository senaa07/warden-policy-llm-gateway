"""The 18 result codes of the firewall, the tools and the api (codes.json, docs/result-codes.md).
A reason ("TAG_DENIED") says which rule or fault it was; its code (403) says what to do."""

import json
from importlib.resources import files
from typing import Any, Literal

Ran = Literal["yes", "no", "unknown"]
CUT_OFF = 520

_doc: dict[str, Any] = json.loads(files("warden_common").joinpath("codes.json").read_text("utf-8"))
CODES: dict[int, dict[str, Any]] = {c["code"]: c for c in _doc["codes"]}
REASONS: dict[str, int] = {c["name"]: c["code"] for c in _doc["codes"]}
REASONS |= {r: int(code) for code, reasons in _doc["reasons"].items() for r in reasons}


def code_of(reason: str | None) -> int:
    """The code of a reason. Unknown or missing: 520, it may have run."""
    return REASONS.get(reason or "", CUT_OFF)


def ran(reason: str | None) -> Ran:
    """Did the action run?"""
    found: Ran = CODES[code_of(reason)]["ran"]
    return found
