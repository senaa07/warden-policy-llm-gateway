"""Missing detail is decided by code, not by the model (before the validator).

For an action tool, a literal identity argument must come from the user's question. If the planned
value is not supported by the question (tolerant compare), or is an undefined ref or "$query", the
plan becomes one answer step with one fixed question. A ref to an earlier step's result is left alone:
the firewall decides about it. The question text and the values are never logged or put in a message.
"""

import re
import unicodedata
from collections.abc import Callable, Collection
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
_IBAN = re.compile(r"\b[A-Za-z]{2}\d{2}(?: ?[A-Za-z0-9]{4}){2,7}(?: ?[A-Za-z0-9]{1,3})?\b")
_EXPLICIT = re.compile(  # a clock time: 3pm, 3:30, 15h30, 9.15 am
    r"\b(\d{1,2})(?:[:.h](\d{2})\s*(am|pm)?|\s*(am|pm))(?!\w)|\b(noon)\b", re.IGNORECASE
)
_TIME = re.compile(  # any way to name a time of day
    r"\b\d{1,2}\s*(?:uhr|h)(?!\w)|\bat (?:\d{1,2}|one|two|three|four|five|six|seven|eight|nine|ten"
    r"|eleven|twelve)\b|\bfrom \d{1,2} to \d{1,2}\b|\b(?:midday|midnight|half past|all day)\b"
    r"|\bquarter (?:past|to)\b|\bo[\'\u2019]?clock\b",
    re.IGNORECASE,
)
_NUM = re.compile(
    r"(\d{1,3}(?:[ ,.\']\d{3})+(?!\d)(?:[.,]\d{1,2})?|\d+(?:[.,]\d+)?)"
    r"(?:\s*(k|m|mio|million|thousand)\b)?(\s*(?:eur\w*|usd|gbp|dollars?)\b|(?<=[\u20ac$\u00a3]\d))?",
    re.IGNORECASE,
)
_MULT = {"k": 1000, "thousand": 1000, "m": 10**6, "mio": 10**6, "million": 10**6}
_WORDS = re.compile(
    r"\b(?:one|two|three|four|five|six|seven|eight|nine|ten|twenty|thirty|forty|fifty|sixty|"
    r"seventy|eighty|ninety|hundred|thousand|dozen)\b",
    re.IGNORECASE,
)
_ISSUE = re.compile(r"(?:#|\b(?:issue|ticket|number|no\.?|pr))\s*#?(\d+)", re.IGNORECASE)


def _fold(s: str) -> str:
    return "".join(
        c for c in unicodedata.normalize("NFKD", s.casefold()) if not unicodedata.combining(c)
    )


def _alnum(s: str) -> str:
    return re.sub(r"[\W_]+", "", _fold(s))


def _whole(want: str, query: str, key: Callable[[str], str]) -> bool:
    """The value equals a whole word of the question, or a run of up to 8 words written apart
    ("DE89 3704 ...", "incident response"); never a part of a word."""
    words = [key(w) for w in query.split()]
    return any("".join(words[i:j]) == want for i in range(len(words)) for j in range(i + 1, i + 9))


def _readings(tok: str) -> set[Decimal]:
    """Every reading of one number: "1,200.50", "1.200,50", "1 200", "50"."""
    t = tok.replace(" ", "").replace("'", "")
    if not re.search(r"[.,]", t):
        return {Decimal(t)}
    last = max(t.rfind("."), t.rfind(","))
    head, tail = re.sub(r"[.,]", "", t[:last]), t[last + 1 :]
    out = {Decimal(f"{head}.{tail}")}  # the last separator as the decimal point
    if len(tail) == 3:  # "1.200": thousands as well
        out.add(Decimal(head + tail))
    return out


def _amounts(text: str) -> set[Decimal]:
    """The amounts a question names: numbers next to a currency word or sign when there are any,
    else every number. IBAN-shaped text is not read."""
    found: list[tuple[set[Decimal], bool]] = []
    for m in _NUM.finditer(_IBAN.sub(" ", text)):
        mult = _MULT.get((m[2] or "").lower(), 1)
        found.append(({r * mult for r in _readings(m[1])}, bool(m[3])))
    near = [r for r, cur in found if cur]
    return {d for r in (near or [r for r, _ in found]) for d in r}


def _clock(m: re.Match[str]) -> tuple[int, int]:
    if m[5]:
        return 12, 0
    h, ap = int(m[1]) % 12 if (m[3] or m[4]) else int(m[1]), (m[3] or m[4] or "").lower()
    return h + (12 if ap == "pm" else 0), int(m[2] or 0)


def _supported(kind: str, value: Any, query: str) -> bool:
    if isinstance(value, list) and value:
        return all(_supported(kind, v, query) for v in value)
    if isinstance(value, bool) or not isinstance(value, str | int | float):
        return False
    text = str(value)
    if kind == "time":
        clocks = {_clock(m) for m in _EXPLICIT.finditer(query)}
        if clocks:  # an explicit time must be the planned one (the date is not checked)
            at = re.search(r"T(\d{2}):(\d{2})", text)
            return at is not None and (int(at[1]), int(at[2])) in clocks
        return _TIME.search(query) is not None
    if kind in ("amount", "number"):
        try:
            want = _readings(text)
        except InvalidOperation:
            return False
        if min(want) <= 0:
            return False
        if kind == "number":  # after "#", issue, ticket, number, no., PR, or the only number
            nums = _ISSUE.findall(query) or (
                re.findall(r"\d+", query) if len(re.findall(r"\d+", query)) == 1 else []
            )
            return want & {Decimal(n) for n in nums} != set()
        have = _amounts(query)
        # a number written as a word ("fifty") cannot be compared: only then is it left to the firewall
        return bool(want & have) or (not have and _WORDS.search(query) is not None)
    if kind in _SHAPE and not _SHAPE[kind].fullmatch(text.replace(" ", "")):
        return False
    if kind == "email":
        return text.casefold() in (w.strip(".,;:!?()<>\"'").casefold() for w in query.split())
    if not (want_s := _alnum(text)):
        return False
    if _whole(want_s, query, _alnum):
        return True
    if kind == "city":  # another spelling, an abbreviation (NYC, LA), or not English
        if any(ord(c) > 127 and c.isalpha() for c in query) or re.search(r"\b[A-Z]{2,4}\b", query):
            return True
        city = _fold(text)
        return any(
            w[0] == city[0] and SequenceMatcher(None, city, w).ratio() >= 0.7
            for w in map(_fold, re.findall(r"\w{3,}", query))
        )
    return False


def _calls(steps: Any, bound: set[str], depth: int = 0) -> Any:
    """Every call step in plan order with the names bound before it (a flat, tolerant walk)."""
    if not isinstance(steps, list) or depth > 8:
        return
    for step in steps:
        if not isinstance(step, dict):
            continue
        if step.get("op") == "call":
            yield step, set(bound)
        if isinstance(step.get("as"), str):  # the loop variable exists inside the body
            bound.add(f"${step['as']}")
        yield from _calls(step.get("body"), bound, depth + 1)
        if isinstance(step.get("cases"), dict):
            for body in step["cases"].values():
                yield from _calls(body, bound, depth + 1)
        if isinstance(step.get("out"), str):
            bound.add(f"${step['out']}")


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
            if isinstance(val, dict) and "ref" in val:  # a result of an earlier step: the firewall
                ok = not isinstance(val["ref"], str) or val["ref"] in names  # decides; else SCHEMA
            elif isinstance(val, dict) and "literal" in val:
                ok = _supported(kind, val["literal"], query)
            else:
                ok = False
            if not ok:
                return {"steps": [{"id": "s1", "op": "answer", "parts": [{"literal": question}]}]}
    return plan
