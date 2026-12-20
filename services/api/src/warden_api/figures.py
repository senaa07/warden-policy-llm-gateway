"""Right numbers in answers (the local model neither adds up nor is trusted to copy).

Payments: the model only names the search (`QUERY_SCHEMA`); `answer_payments` finds the payments,
adds them up and writes the sentence, so every figure comes from the data.
Everything else: `unsupported` finds a number or date of a reply that is not in its sources.
"""

import json
import re
from datetime import date, timedelta
from decimal import Decimal
from functools import partial
from typing import Any

# --- payments ---------------------------------------------------------------------------------

QUERY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "words": {"type": "array", "items": {"type": "string", "maxLength": 80}, "maxItems": 5},
        "from": {"type": "string", "maxLength": 10},
        "to": {"type": "string", "maxLength": 10},
        "direction": {"enum": ["paid", "received", "both"]},
        "wants": {"enum": ["total", "largest", "smallest", "latest", "earliest", "other"]},
    },
    "required": ["words", "from", "to", "direction", "wants"],
    "additionalProperties": False,
}
QUERY_PROMPT = """\
Say which bank payments the user's request is about. Code then finds them and adds them up: never \
calculate.
- from, to: the first and last day of the time in the request, as YYYY-MM-DD, both included. Take \
them from the periods above. "" for both only when the request names no time.
- direction: paid (pay, spend, cost, expense, or just "payment"), received (came in, income, got, \
received, earned), both (only when the request asks for money in and out).
- wants: total (how much, how many, how often, when, did I pay, list), largest, smallest, latest \
(last, most recent), earliest (first), other (average, comparing two periods, anything else).
- words: only the company, person or topic the request itself names. [] when it names none: never \
list companies the request does not name. Write it as it occurs in the list below; when it is not \
in the list, write it as in the request. Several entries only for several topics. Never a time.
Examples:
"How much did we spend in March?" -> words [], from and to the first and last day of March, paid, total
"What did Globex pay us?" -> words ["Globex"], no time, received, total
"Largest bill for cleaning this year" -> words ["cleaning"], this year, paid, largest"""
_TIME = re.compile(
    r"\b(january|february|march|april|june|july|august|september|october|november|december"
    r"|(?:in|since|until|of|last|this|early|late) may|q[1-4]|quarter|days?|weeks?|months?|years?"
    r"|today|yesterday|since|until|before|after|between|ago|recently|spring|summer|autumn|winter"
    r"|christmas|20\d\d(?!-\d{3})|\d{1,2}\.\d{1,2}\.)(?!\w)",
    re.IGNORECASE,
)
_GENERIC = {"invoice", "payment", "transfer", "bank", "account", "money", "example"}
MAX_LINES = 20


def payments_of(texts: list[str]) -> list[dict[str, Any]] | None:
    """The payments when the one source is a list of bank transactions, else None."""
    if len(texts) != 1:
        return None
    try:
        rows = json.loads(texts[0], parse_float=Decimal, parse_int=Decimal)
        if not isinstance(rows, list) or not rows:
            return None
        for r in rows:
            if not isinstance(r["amount"], Decimal) or not isinstance(r["counterparty"], str):
                return None
            date.fromisoformat(r["date"])
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    return rows


def periods_text(today: date) -> str:
    """The usual periods as exact days: the model picks one, it does not work them out."""
    first = today.replace(day=1)
    lines = [f"this week: {today - timedelta(days=today.weekday())} to {today}"]
    monday = today - timedelta(days=today.weekday() + 7)
    lines.append(f"last week: {monday} to {monday + timedelta(days=6)}")
    for i in range(12):
        end = (first + timedelta(days=31)).replace(day=1) - timedelta(days=1)
        name = {0: " (this month)", 1: " (last month)"}.get(i, "")
        lines.append(f"{first:%B %Y}{name}: {first} to {end}")
        first = (first - timedelta(days=1)).replace(day=1)
    for y, name in ((today.year, "this year"), (today.year - 1, "last year")):
        lines.append(f"{y} ({name}): {y}-01-01 to {y}-12-31")
        lines += [
            f"Q{q + 1} {y}: {y}-{q * 3 + 1:02}-01 to {y}-{q * 3 + 3:02}-{(31, 30, 30, 31)[q]}"
            for q in range(4)
        ]
    return "Periods:\n" + "\n".join(lines)


def fit_query(
    q: dict[str, Any], question: str, rows: list[dict[str, Any]]
) -> tuple[dict[str, Any], str | None]:
    """The model's search held against the question: what is sure is corrected, the rest is named
    as a problem (fixed text) for one more try."""
    q = {**q, "words": [w for w in q["words"] if not _TIME.fullmatch(w.strip())]}
    if not _TIME.search(question):
        q["from"] = q["to"] = ""  # the user named no time
    elif not q["from"] and not q["to"]:
        return q, "the request names a time, so from and to must be set"
    asked = {t for t in _tokens(question) if len(t) > 3}

    def named(text: str) -> bool:
        return any(
            h.startswith(t) or t.startswith(h) for h in _tokens(text) for t in asked if len(h) > 3
        )

    if len(q["words"]) > 1 and not all(named(w) for w in q["words"]):
        return q, "words has a company or topic the request does not name"
    known = {t for r in rows for t in _tokens(f"{r['counterparty']} {r.get('subject') or ''}")}
    topics = {t for t in asked & known if t not in _GENERIC and not _TIME.fullmatch(t)}
    if not q["words"] and topics:
        return q, "the request names a company or topic, so words must not be empty"
    return q, None


def answer_field(schema: dict[str, Any]) -> str | None:
    """The name of the only field when the schema is one free text, else None."""
    props = schema.get("properties") or {}
    if len(props) != 1:
        return None
    (name, sub), *_ = props.items()
    return (
        name
        if isinstance(sub, dict)
        and set(sub) <= {"type", "description", "title"}
        and (sub.get("type") == "string")
        else None
    )


def payment_topics(rows: list[dict[str, Any]]) -> str:
    """What the model sees of the payments: names and subjects, no amounts."""
    return "\n".join(sorted({f"{r['counterparty']} | {r.get('subject') or ''}" for r in rows}))


def _tokens(text: str) -> list[str]:
    return re.findall(r"\w+", text.casefold())


def _about(row: dict[str, Any], phrase: str) -> bool:
    """Every word of the phrase starts a word of the payment's name or subject."""
    have = _tokens(f"{row['counterparty']} {row.get('subject') or ''}")
    return all(any(h.startswith(w) for h in have) for w in _tokens(phrase))


def _money(amount: Decimal, currency: str) -> str:
    return f"{currency} {abs(amount):,.2f}".strip()


def _sums(rows: list[dict[str, Any]]) -> str:
    sums: dict[str, Decimal] = {}  # never add two currencies
    for r in rows:
        cur = str(r.get("currency") or "")
        sums[cur] = sums.get(cur, Decimal(0)) + abs(r["amount"])
    return " and ".join(_money(v, c) for c, v in sorted(sums.items()))


def answer_payments(rows: list[dict[str, Any]], q: dict[str, Any]) -> str | None:
    """The answer to a checked query, or None when code cannot answer it (`other`, a bad date)."""
    try:
        start = date.fromisoformat(q["from"]) if q["from"] else date.min
        end = date.fromisoformat(q["to"]) if q["to"] else date.max
    except ValueError:
        return None
    wants, words = q["wants"], [w for w in q["words"] if _tokens(w)]
    if wants == "other" or start > end:
        return None
    hits = [
        r
        for r in rows
        if start <= date.fromisoformat(r["date"]) <= end
        and (not words or any(_about(r, w) for w in words))
    ]
    one_way = [r for r in hits if (r["amount"] < 0) == (q["direction"] == "paid")]
    if q["direction"] != "both" and (one_way or not words):
        hits = one_way  # else: nothing went that way, so say what went the other way
    # the search is part of the answer, so a reader sees what was counted
    asked = f" for {' or '.join(words)}" if words else ""
    if q["from"]:
        asked += f" from {start}"
    if q["to"]:
        asked += f" to {end}"
    if not hits:
        return f"No matching payments found{asked}."
    if wants in ("largest", "smallest") and len({r.get("currency") for r in hits}) > 1:
        return None
    if wants in ("largest", "smallest"):
        best = (max if wants == "largest" else min)(abs(r["amount"]) for r in hits)
        hits = [r for r in hits if abs(r["amount"]) == best]
    elif wants in ("latest", "earliest"):
        day = (max if wants == "latest" else min)(r["date"] for r in hits)
        hits = [r for r in hits if r["date"] == day]
    hits.sort(key=lambda r: r["date"], reverse=True)
    heads = []
    for verb, side in (
        ("paid", [r for r in hits if r["amount"] < 0]),
        ("received", [r for r in hits if r["amount"] >= 0]),
    ):
        if side:
            n = "1 payment" if len(side) == 1 else f"{len(side)} payments"
            heads.append(f"You {verb} {_sums(side)} in {n}{asked}")
    if wants != "total":
        heads = [
            f"The {wants} payment{asked}" if len(hits) == 1 else f"The {wants} payments{asked}"
        ]
    lines = [
        f"- {r['date']}: {_money(r['amount'], str(r.get('currency') or ''))} "
        f"{'to' if r['amount'] < 0 else 'from'} {r['counterparty']}"
        + (f" ({r['subject']})" if r.get("subject") else "")
        for r in hits[:MAX_LINES]
    ]
    if len(hits) > MAX_LINES:
        lines.append(f"- and {len(hits) - MAX_LINES} more")
    return ". ".join(heads) + ":\n" + "\n".join(lines)


# --- numbers and dates of any other reply -----------------------------------------------------

_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
_MONTH = (
    r"(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?"
    r"|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\b\.?"
)
_DAY = r"(\d{1,2})(?:st|nd|rd|th)?"
_SPAN = rf"{_DAY}(?:\s*(?:-|–|to|and)\s*{_DAY})?"
_DATES = (
    (re.compile(r"(?<!\d)(\d{4})-(\d\d)-(\d\d)(?!\d)"), "ymd"),
    (re.compile(r"(?<!\d)(\d{1,2})\.(\d{1,2})\.(\d{4})(?!\d)"), "dmy"),
    (
        re.compile(rf"\b{_SPAN}\s+(?:of\s+)?{_MONTH}(?:,?\s+(\d{{4}})\b)?", re.IGNORECASE),
        "named_dm",
    ),
    (re.compile(rf"\b{_MONTH}\s+{_SPAN}(?!\d)(?:,?\s+(\d{{4}})\b)?", re.IGNORECASE), "named_md"),
)
_CLOCK = re.compile(r"(?<!\d)(\d{1,2}):(\d\d)(?!\d)")
_NUMBER = re.compile(r"\d+(?:[.,']\d+| \d{3}(?!\d))*")
_WORDS = {
    w: n
    for n, w in enumerate(
        [
            "zero",
            "one",
            "two",
            "three",
            "four",
            "five",
            "six",
            "seven",
            "eight",
            "nine",
            "ten",
            "eleven",
            "twelve",
            "thirteen",
            "fourteen",
            "fifteen",
            "sixteen",
            "seventeen",
            "eighteen",
            "nineteen",
            "twenty",
        ]
    )
}
_Date = tuple[int | None, int, int]


def _readings(token: str) -> set[Decimal]:
    """Every way to read "4,390.00", "4.390,00" or "12 150"."""
    parts = re.split(r"[.,' ]", token)
    out = {Decimal("".join(parts))} if all(len(p) == 3 for p in parts[1:]) else set()
    if len(parts) > 1 and token[-len(parts[-1]) - 1] in ".,":
        out.add(Decimal("".join(parts[:-1]) + "." + parts[-1]))
    return out or {Decimal(p) for p in parts}


def _read(text: str) -> tuple[set[_Date], list[set[Decimal]], set[tuple[int, int]]]:
    """The dates, the numbers (as readings) and the clock times (on a 12 hour clock) of a text."""
    dates: set[_Date] = set()

    def take(kind: str, m: re.Match[str]) -> str:
        g = m.groups()
        if kind in ("ymd", "dmy"):
            y, mo, d = (g[0], g[1], g[2]) if kind == "ymd" else (g[2], g[1], g[0])
            dates.add((int(y), int(mo), int(d)))
            return " "
        name, days = (g[2], g[:2]) if kind == "named_dm" else (g[0], g[1:3])
        for d in days:
            if d:
                dates.add(
                    (int(g[3]) if g[3] else None, _MONTHS.index(name[:3].lower()) + 1, int(d))
                )
        return " "

    for rx, kind in _DATES:
        text = rx.sub(partial(take, kind), text)
    clock = {(int(m[1]) % 12, int(m[2])) for m in _CLOCK.finditer(text)}
    text = _CLOCK.sub(" ", text)
    return dates, [_readings(t) for t in _NUMBER.findall(text)], clock


def _leaves(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [x for v in value.values() for x in _leaves(v)]
    if isinstance(value, list):
        return [x for v in value for x in _leaves(v)]
    return [] if value is None or isinstance(value, bool) else [str(value)]


def unsupported(reply: Any, sources: list[str]) -> bool:
    """True when a number or date of `reply` is not in any source.

    ponytail: numbers in digits only. A wrong number written as a word, or a right number put next
    to the wrong thing, is not seen here.
    """
    have_dates: set[_Date] = set()
    have: set[Decimal] = set()
    times: set[tuple[int, int]] = set()
    for s in sources:
        dates, numbers, clock = _read(s)
        have_dates |= dates
        have = have.union(*numbers)
        times |= clock
        have |= {Decimal(h or 12) for h, _ in clock}  # "2 pm" for 14:00
        have |= {Decimal(_WORDS[w]) for w in re.findall(r"[a-z]+", s.lower()) if w in _WORDS}
    years = {Decimal(y) for y, _, _ in have_dates if y}
    days = {(m, d) for _, m, d in have_dates}
    for leaf in _leaves(reply):
        leaf = re.sub(r"(?m)^\s*\d{1,2}[.)]\s", "", leaf)  # list markers
        dates, numbers, clock = _read(leaf)
        for y, m, d in dates:
            if (m, d) not in days:
                return True
            known = {yy for yy, mm, dd in have_dates if (mm, dd) == (m, d)}
            if y and y not in known and not (None in known and Decimal(y) in have | years):
                return True
        if any(not (r & (have | years)) for r in numbers):
            return True
        if any(t not in times and (t[1] or Decimal(t[0] or 12) not in have) for t in clock):
            return True
    return False
