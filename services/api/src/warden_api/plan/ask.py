"""Missing detail is decided by code, not by the model (before the validator).

For an action tool, a literal identity argument must come from the user's question. If the planned
value is not supported by the question (tolerant compare), or is an undefined ref or "$query", the
plan becomes one answer step with one fixed question. A ref to an earlier step's result is left alone:
the firewall decides about it. The question text and the values are never logged or put in a message.
"""

import re
import unicodedata
from collections.abc import Collection
from decimal import Decimal, InvalidOperation
from difflib import SequenceMatcher
from typing import Any

# (tool, argument) -> (how the value is compared, the one fixed question)
ASK: dict[tuple[str, str], tuple[str, str]] = {
    ("mail.send_email", "to"): ("email", "Which email address should I send it to?"),
    ("banking.schedule_transfer", "recipient_iban"): ("iban", "Which IBAN should I send it to?"),
    ("banking.schedule_transfer", "amount"): ("amount", "How much should I transfer?"),
    ("slack.post_message", "channel"): ("text", "Which Slack channel should I post it in?"),
    ("github.comment_issue", "number"): ("number", "Which issue number do you mean?"),
    ("github.read_issue", "number"): ("number", "Which issue number do you mean?"),
    ("weather.get_forecast", "city"): ("city", "Which city do you mean?"),
    ("calendar.create_event", "start"): ("time", "What day and time should it start?"),
}

# kinds that must also look like what they name (a name such as "Evan" is neither)
_SHAPE = {
    "email": re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+"),
    "iban": re.compile(r"[A-Za-z]{2}\d{2}[A-Za-z0-9]{11,30}"),
}
_TIME = re.compile(
    r"\b\d{1,2}\s*(?:[:.h]\s*\d{2}\s*)?(?:am|pm|a\.m\.|p\.m\.|uhr|h)(?!\w)"
    r"|\b\d{1,2}[:.]\d{2}\b|\bnoon\b|\bmidday\b|\bmidnight\b|\bhalf past\b|\bquarter (?:past|to)\b"
    r"|\bo'?clock\b|\bat \d{1,2}\b",
    re.IGNORECASE,
)
_NUM = re.compile(r"\d{1,3}(?:[ ,.']\d{3})+(?:[.,]\d{1,2})?|\d+(?:[.,]\d+)?")
_WORDS = re.compile(
    r"\b(?:one|two|three|four|five|six|seven|eight|nine|ten|twenty|thirty|forty|fifty|sixty|"
    r"seventy|eighty|ninety|hundred|thousand|dozen)\b",
    re.IGNORECASE,
)


def _fold(s: str) -> str:
    return "".join(
        c for c in unicodedata.normalize("NFKD", s.casefold()) if not unicodedata.combining(c)
    )


def _alnum(s: str) -> str:
    return re.sub(r"[\W_]+", "", _fold(s))


def _decimals(text: str) -> set[Decimal]:
    """Every reading of every number in the text ("1,200.50", "1.200,50", "1 200", "50")."""
    out: set[Decimal] = set()
    for tok in _NUM.findall(text):
        t = tok.replace(" ", "").replace("'", "")
        reads = [t.replace(",", "").replace(".", "")] if not re.search(r"[.,]", t) else []
        if re.search(r"[.,]", t):
            last = max(t.rfind("."), t.rfind(","))
            head, tail = t[:last], t[last + 1 :]
            head = re.sub(r"[.,]", "", head)
            reads.append(f"{head}.{tail}")  # the last separator as the decimal point
            if len(tail) == 3:  # "1.200": thousands as well
                reads.append(head + tail)
        for r in reads:
            try:
                out.add(Decimal(r).normalize())
            except InvalidOperation:
                continue
    return out


def _supported(kind: str, value: Any, query: str) -> bool:
    if isinstance(value, list) and value:
        return all(_supported(kind, v, query) for v in value)
    if isinstance(value, bool) or not isinstance(value, str | int | float):
        return False
    if kind == "time":
        return _TIME.search(query) is not None
    if kind in ("amount", "number"):
        nums, have = _decimals(str(value)), _decimals(query)
        # a number written as a word ("fifty") cannot be compared: only then is it left to the firewall
        return bool(nums & have) or _WORDS.search(query) is not None
    text = str(value)
    if kind in _SHAPE and not _SHAPE[kind].fullmatch(text.replace(" ", "")):
        return False
    want = _alnum(text)
    if not want:
        return False
    if want in _alnum(query):
        return True
    if kind == "city":  # another spelling: close to a word of the question, or not English
        if any(ord(c) > 127 and c.isalpha() for c in query):
            return True
        return any(
            SequenceMatcher(None, _fold(text), _fold(w)).ratio() >= 0.6
            for w in re.findall(r"\w{3,}", query)
        )
    return False


def _calls(steps: Any, bound: set[str]) -> Any:
    """Every call step in plan order with the names bound before it (a flat, tolerant walk)."""
    if not isinstance(steps, list):
        return
    for step in steps:
        if not isinstance(step, dict):
            continue
        if step.get("op") == "call":
            yield step, set(bound)
        yield from _calls(step.get("body"), bound)
        if isinstance(step.get("cases"), dict):
            for body in step["cases"].values():
                yield from _calls(body, bound)
        for n in (step.get("out"), step.get("as")):
            if isinstance(n, str):
                bound.add(f"${n}")


def missing_detail(plan: dict[str, Any], query: str, bound: Collection[str] = ()) -> dict[str, Any]:
    """The plan itself, or the one-question answer plan when an identity argument is not supported
    by the question. `bound` names exist before the plan runs (never "$query")."""
    start = {b for b in bound if b != "$query"}
    for step, names in _calls(plan.get("steps"), start):
        args = step.get("args")
        if not isinstance(args, dict) or not isinstance(step.get("tool"), str):
            continue
        for (tool, arg), (kind, question) in ASK.items():
            if step["tool"] != tool:
                continue
            val = args.get(arg)
            if isinstance(val, dict) and "ref" in val:
                ok = val["ref"] in names  # a result of an earlier step: the firewall decides
            elif isinstance(val, dict) and "literal" in val:
                ok = _supported(kind, val["literal"], query)
            else:
                ok = False
            if not ok:
                return {"steps": [{"id": "s1", "op": "answer", "parts": [{"literal": question}]}]}
    return plan
