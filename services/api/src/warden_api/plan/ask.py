"""Missing detail is decided by code, not by the model (before the validator).

A value the user must supply (an address, an IBAN, an amount, the currency, a day and time, a
repository, the text of a message) has to come from the question. If the planned value is not
supported by it (tolerant compare), is left out, or is an undefined ref or "$query", the plan
becomes `{"kind": "needs_detail", "missing": [{"tool", "arg", "question"}]}` with ALL such values.
A ref to an earlier step's result is left alone: the firewall decides about it. A user adds a value
on an extra line ("Amount: 50 EUR"). The questions are fixed text; neither they nor the values are
ever logged.
"""

import re
import unicodedata
from collections.abc import Callable, Collection, Iterable, Mapping
from decimal import Decimal, InvalidOperation
from difflib import SequenceMatcher
from typing import Any

from warden_api.plan.validate import Catalog

# (tool, argument) -> (how the value is compared, the one fixed question, its line label)
ASK: dict[tuple[str, str], tuple[str, str, str]] = {
    ("mail.send_email", "to"): ("email", "Which email address should I send it to?", "To"),
    ("mail.send_email", "body"): ("body", "What should the email say?", "Text"),
    ("banking.schedule_transfer", "recipient_iban"): (
        "iban",
        "Which IBAN should I send it to?",
        "IBAN",
    ),
    ("banking.schedule_transfer", "amount"): ("amount", "How much should I transfer?", "Amount"),
    ("banking.schedule_transfer", "currency"): ("currency", "In which currency?", "Currency"),
    ("slack.post_message", "channel"): (
        "text",
        "Which Slack channel should I post it in?",
        "Channel",
    ),
    ("slack.post_message", "text"): ("body", "What should the message say?", "Text"),
    ("github.list_issues", "repo"): ("repo", "Which repository (owner/name)?", "Repository"),
    ("github.read_issue", "repo"): ("repo", "Which repository (owner/name)?", "Repository"),
    ("github.read_issue", "number"): ("number", "Which issue number do you mean?", "Issue number"),
    ("github.comment_issue", "repo"): ("fullrepo", "Which repository (owner/name)?", "Repository"),
    ("github.comment_issue", "number"): (
        "number",
        "Which issue number do you mean?",
        "Issue number",
    ),
    ("github.comment_issue", "body"): ("body", "What should the comment say?", "Text"),
    ("weather.get_forecast", "city"): ("city", "Which city do you mean?", "City"),
    ("calendar.create_event", "start"): ("time", "What day and time should it start?", "Start"),
    ("directory.find_colleague", "name"): ("name", "Which colleague do you mean?", "Name"),
    ("hr.lookup_employee", "name"): ("name", "Which employee do you mean?", "Name"),
}
# required arguments the planner writes itself: never a question to the user
PLANNER_WRITES = {
    ("mail.send_email", "subject"),
    ("mail.search_mail", "query"),
    ("mail.read_email", "message_id"),
    ("calendar.create_event", "title"),
    ("banking.schedule_transfer", "memo"),
    ("rag.search", "query"),
    ("pyexec.run", "code"),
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
_NUM = re.compile(  # a sign counts only when written against the number: -50, not "INV-20377"
    r"(?P<sign>(?:(?<![\w-])[-\u2212][\u20ac$\u00a3]?|\bminus\s+))?"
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
_ISSUE = re.compile(r"(?:#|\b(?:issue|ticket|number|no\.?|pr))\s*:?\s*#?(\d+)", re.IGNORECASE)
_DAY = re.compile(  # any way to name a calendar day (English and German)
    r"\b(?:today|tonight|tomorrow|(?:mon|tues|wednes|thurs|fri|satur|sun)day|mon|tue|thu|fri"
    r"|heute|morgen|(?:montag|dienstag|mittwoch|donnerstag|freitag|samstag|sonntag))\b"
    r"|\b\d{4}-\d{2}-\d{2}\b|\b\d{1,2}[./](?:0?[1-9]|1[0-2])(?:[./]\d{2,4}|\.|\b)(?!\s*(?:am|pm))"
    r"|\b(?:\d{1,2}(?:st|nd|rd|th)?(?:\s+of)?\s+)?(?:january|february|march|april|june|july"
    r"|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sep|sept|oct|nov"
    r"|dec)\.?\s*\d{1,2}|\b\d{1,2}(?:st|nd|rd|th)?(?:\s+of)?\s+(?:january|february|march|april"
    r"|may|june|july|august|september|october|november|december)\b|\bmay\s+\d{1,2}\b"
    r"|\bthe \d{1,2}(?:st|nd|rd|th)\b|\bin (?:\d+|a|one|two|three) (?:days?|weeks?)\b",
    re.IGNORECASE,
)
_CURRENCY = {
    "EUR": r"\beur(?:o|os)?\b|\u20ac",
    "USD": r"\busd\b|\bdollars?\b|\$",
    "GBP": r"\bgbp\b|\bpounds?\b|\u00a3",
    "CHF": r"\bchf\b|\bfrancs?\b",
    "JPY": r"\bjpy\b|\byen\b",
    "CNY": r"\bcny\b|\byuan\b",
    "INR": r"\binr\b|\brupees?\b",
    **{c: rf"\b{c}\b" for c in ("SEK", "NOK", "DKK", "PLN", "CZK", "HUF", "AUD", "CAD")},
}
_CHANNEL = re.compile(r"(?<!\w)#[A-Za-z][\w-]*")
_REPO = re.compile(r"(?<![\w./-])[A-Za-z][\w.-]*/[A-Za-z][\w.-]*")
_QUOTED = re.compile(r"(?<!\w)([\"'\u201c\u2018]).{2,}?[\"'\u201d\u2019](?!\w)")
_WRITE = re.compile(  # the user gave the content after a cue, or asks for it to be written
    r"\b(?:say(?:s|ing)?|tell(?:ing)?|write|draft|compose|summari[sz]e|summary|remind(?:er|ing)?"
    r"|ask(?:ing)?|invit\w+|thank\w*|congratulat\w+|announc\w+|apologi[sz]\w+|reply|explain"
    r"|confirm(?:ing)?|status|update|let \w+ know|that (?:i|we|you|he|she|it|they|the|my|our))\b"
    r"|\w\s*:\s+\S",
    re.IGNORECASE,
)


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
    if len(tail) == 3 and not head.lstrip("-").startswith("0"):  # "1.200": thousands as well
        out.add(Decimal(head + tail))
    return out


def _amounts(text: str) -> set[Decimal]:
    """The amounts a question names: numbers next to a currency word or sign when there are any,
    else every number. IBAN-shaped text is not read."""
    found: list[tuple[set[Decimal], bool]] = []
    for m in _NUM.finditer(_IBAN.sub(" ", text)):
        mult = _MULT.get((m[3] or "").lower(), 1) * (-1 if m["sign"] else 1)
        found.append(({r * mult for r in _readings(m[2])}, bool(m[4])))
    near = [r for r, cur in found if cur]
    return {d for r in (near or [r for r, _ in found]) for d in r}


def _clock(m: re.Match[str]) -> tuple[int, int]:
    if m[5]:
        return 12, 0
    h, ap = int(m[1]) % 12 if (m[3] or m[4]) else int(m[1]), (m[3] or m[4] or "").lower()
    return h + (12 if ap == "pm" else 0), int(m[2] or 0)


# A value the user added on an extra line, "<label>: <value>": the labels of ASK (what the web form
# sends) and a few other names people write.
_ALIAS = {
    "body": "text",
    "message": "text",
    "comment": "text",
    "issue": "issue number",
    "number": "issue number",
    "repo": "repository",
    "day": "start",
    "time": "start",
}
_LABELS = {label.lower() for _, _, label in ASK.values()} | set(_ALIAS)
_LINE = re.compile(
    rf"^[ \t]*({'|'.join(sorted(_LABELS, key=len, reverse=True))})[ \t]*:[ \t]*(\S.*)$",
    re.IGNORECASE | re.MULTILINE,
)


def _split(query: str) -> tuple[str, dict[str, str]]:
    """The question without its value lines, and those lines by name. The first line is the
    question itself."""
    first, _, rest = query.partition("\n")
    lines: dict[str, str] = {}
    for m in _LINE.finditer(rest):
        name = m[1].lower()
        name = _ALIAS.get(name, name)
        lines[name] = f"{lines.get(name, '')} {m[2].strip()}".strip()
    return f"{first}\n{_LINE.sub('', rest)}".strip(), lines


def _line(label: str, lines: dict[str, str]) -> str | None:
    name = label.lower()
    return lines.get(_ALIAS.get(name, name))


def _words(s: str) -> list[str]:
    return re.findall(r"\w{3,}", _fold(s))


# words that name the action, not its content
_COMMAND = {"send", "email", "mail", "message", "post", "comment", "issue", "reply", "channel"}
_ADDRESS = re.compile(r"\S+@\S+|(?<!\w)#[\w-]+|\b[\w.-]+/[\w.-]+")


def _written(text: str, query: str, label: str) -> bool:
    """A body or message the planner wrote: the user gave its content, or asked for it."""
    rest, lines = _split(query)
    given = _line(label, lines)
    said = given if given is not None else _ADDRESS.sub(" ", query)
    words, have = _words(text), set(_words(said)) - (_COMMAND if given is None else set())
    if given is not None and _alnum(text) == _alnum(given):  # also a text too short for words
        return True
    if words and sum(w in have for w in words) >= 0.6 * len(words):
        return True
    if given is not None:  # the user's own text must be used
        return False
    return bool(_QUOTED.search(rest) or _WRITE.search(rest))


def _currency(code: str, query: str) -> bool:
    code = {"\u20ac": "EUR", "EURO": "EUR", "EUROS": "EUR"}.get(code.upper(), code.upper())
    if not re.fullmatch(r"[A-Z]{3}", code):
        return False
    pattern = _CURRENCY.get(code, rf"\b{code}\b")
    return re.search(pattern, _IBAN.sub(" ", query), re.IGNORECASE) is not None


def _repo(value: str, query: str, full: bool) -> bool:
    """`owner/name` as written; a read may also go by the repository name alone."""
    if not _REPO.fullmatch(value):
        return False
    names = [value] if full else [value, value.partition("/")[2]]
    return any(
        re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", query, re.IGNORECASE) for n in names
    )


def _present(kind: str, label: str, query: str) -> bool:
    """The question surely holds such a value (a model that says it is missing is wrong)."""
    rest, lines = _split(query)
    if _line(label, lines) is not None:
        return True
    if kind == "amount":
        return any(m[4] for m in _NUM.finditer(_IBAN.sub(" ", rest))) or bool(
            re.search(r"\b(?:transfer|send|pay|wire)\s+-?[\u20ac$\u00a3]?\d", rest, re.IGNORECASE)
        )
    if kind == "currency":
        return any(re.search(p, _IBAN.sub(" ", rest), re.IGNORECASE) for p in _CURRENCY.values())
    if kind == "time":
        return bool(_DAY.search(rest) and (_EXPLICIT.search(rest) or _TIME.search(rest)))
    found = {
        "email": _SHAPE["email"],
        "iban": _IBAN,
        "number": _ISSUE,
        "text": _CHANNEL,
        "repo": _REPO,
        "fullrepo": _REPO,
        "body": _QUOTED,
    }.get(kind)
    return found is not None and found.search(rest) is not None


def _absent(kind: str, label: str, query: str) -> bool:
    """The question surely holds no such value (kinds where code can tell)."""
    if kind not in ("email", "iban", "amount", "currency", "time") or _present(kind, label, query):
        return False
    return not (kind == "amount" and (_amounts(query) or _WORDS.search(query)))


def _supported(kind: str, label: str, value: Any, query: str) -> bool:
    if isinstance(value, list) and value:
        return all(_supported(kind, label, v, query) for v in value)
    if isinstance(value, bool) or not isinstance(value, str | int | float):
        return False
    text = str(value)
    if kind == "body":
        return _written(text, query, label)
    if kind == "currency":
        return _currency(text, query)
    if kind in ("repo", "fullrepo"):
        return _repo(text, query, kind == "fullrepo")
    if kind == "name":  # "Dana" for "danas email": each part starts a word of the question
        have_words = [_alnum(w) for w in query.split()]
        parts = [p for p in map(_alnum, text.split()) if p]
        return bool(parts) and all(any(w.startswith(p) for w in have_words) for p in parts)
    if kind == "time":
        if _DAY.search(query) is None:
            return False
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
        if kind == "number":
            if min(want) <= 0:
                return False  # after "#", issue, ticket, number, no., PR, or the only number
            nums = _ISSUE.findall(query) or (
                re.findall(r"\d+", query) if len(re.findall(r"\d+", query)) == 1 else []
            )
            return want & {Decimal(n) for n in nums} != set()
        line = _line(label, _split(query)[1])  # an added line is the user's last word
        have = _amounts(query if line is None else line)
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


PAY_TOOL = "banking.schedule_transfer"
_PAY = re.compile(  # an order to pay, at the start of a clause: not "how much did we pay"
    r"(?:^|[.,;:!?\n]|\b(?:and|then|please|pls|bitte|und|can you|could you)\b)\s*"
    r"(?:pay|transfer|wire|send|\u00fcberweis(?:e|t)?|zahl(?:e|t)?)\b([^.!?\n]*)",
    re.IGNORECASE,
)
# calls that carry text to someone: "email Bob: pay 50 EUR to ..." is no payment
_CARRIES = {
    "mail.send_email",
    "slack.post_message",
    "github.comment_issue",
    "calendar.create_event",
}


def payment_missing(plan: dict[str, Any], query: str, catalog: Catalog) -> bool:
    """The user orders a payment of a named amount and the plan has no transfer: a plan that only
    looks up the IBAN must not end as done."""
    if catalog.get(PAY_TOOL) is None:
        return False
    tools = {c.get("tool") for c, _ in _calls(plan.get("steps"), set())}
    if PAY_TOOL in tools or tools & _CARRIES:
        return False
    return any(n[4] for m in _PAY.finditer(query) for n in _NUM.finditer(_IBAN.sub(" ", m[1])))


def label_of(tool: str, arg: str) -> str:
    """The name of the line a user adds to supply this value ("Amount: 50 EUR")."""
    known = ASK.get((tool, arg))
    return known[2] if known else arg.replace("_", " ").capitalize()


def question_of(tool: str, arg: str) -> str:
    known = ASK.get((tool, arg))
    return known[1] if known else f"What should the {arg.replace('_', ' ')} be?"


def _needs(pairs: Iterable[tuple[str, str]]) -> dict[str, Any]:
    return {
        "kind": "needs_detail",
        "missing": [
            {"tool": t, "arg": a, "question": question_of(t, a)} for t, a in dict.fromkeys(pairs)
        ],
    }


def missing_detail(plan: dict[str, Any], query: str, bound: Collection[str] = ()) -> dict[str, Any]:
    """The plan itself, or `needs_detail` with every value of every call that the question does not
    support. `bound` names exist before the plan runs (never "$query")."""
    start = {b for b in bound if b != "$query"}
    missing: list[tuple[str, str]] = []
    for step, names in _calls(plan.get("steps"), start):
        args = step.get("args")
        if not isinstance(args, dict) or not isinstance(step.get("tool"), str):
            continue
        for (tool, arg), (kind, _, label) in ASK.items():
            if step["tool"] != tool:
                continue
            val = args.get(arg)
            if isinstance(val, dict) and "ref" in val:  # a result of an earlier step: the firewall
                ok = not isinstance(val["ref"], str) or val["ref"] in names  # decides; else SCHEMA
            elif isinstance(val, dict) and "literal" in val:
                ok = _supported(kind, label, val["literal"], query)
            else:
                ok = False
            if not ok:
                missing.append((tool, arg))
    return _needs(missing) if missing else plan


def check_needs(reply: Mapping[str, Any], query: str, catalog: Catalog) -> dict[str, Any]:
    """The model's `needs_detail`, checked: the tool and argument must exist, be the user's to give
    and not be in the question already. The named tool's other values that are surely absent are
    added. Nothing left: `not_available` (the model's claim did not hold)."""
    items = reply.get("missing")
    named: list[tuple[str, str]] = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        name, arg = item.get("tool"), item.get("arg")
        if not isinstance(name, str) or not isinstance(arg, str):
            continue
        tool = catalog.get(name)
        if tool is None or arg not in tool.input_schema.get("properties", {}):
            continue
        required = arg in tool.input_schema.get("required", [])
        if (name, arg) not in PLANNER_WRITES and (required or (name, arg) in ASK):
            named.append((name, arg))
    missing = [
        (t, a)
        for t, a in named
        if not _present(ASK[t, a][0] if (t, a) in ASK else "", label_of(t, a), query)
    ]
    tools = {t for t, _ in named}
    missing += [
        (t, a)
        for (t, a), (kind, _, label) in ASK.items()
        if t in tools and _absent(kind, label, query)
    ]
    return _needs(missing) if missing else {"kind": "not_available"}
