"""Front-matter labels of a corpus file. Fail closed: a missing or invalid label rejects the file;
nothing is ever defaulted (least of all to public)."""

import re
from dataclasses import dataclass
from datetime import date

import yaml

SOURCES = frozenset({"wiki", "drive", "policy_repo", "website"})
CONFIDENTIALITY = frozenset({"public", "internal", "confidential", "restricted"})
INTEGRITY = frozenset({"untrusted", "trusted"})
PUBLIC = "public"

_FRONT = re.compile(r"\A---[ \t]*\n(.*?\n)?---[ \t]*(?:\n|\Z)", re.DOTALL)


class LabelError(Exception):
    def __init__(self, path: str, reason: str) -> None:
        super().__init__(f"{path or '<text>'}: {reason}")
        self.path = path
        self.reason = reason


@dataclass(frozen=True)
class DocMeta:
    title: str
    source: str
    confidentiality: str
    readers: list[str]
    integrity: str
    # Optional descriptive context (not security labels): owning team and ISO dates.
    owner: str | None = None
    effective: str | None = None
    updated: str | None = None


def parse(text: str, known_principals: set[str], path: str = "") -> tuple[DocMeta, str]:
    """Split a markdown file into labels and body; raise LabelError for any label problem."""

    def bad(reason: str) -> LabelError:
        return LabelError(path, reason)

    m = _FRONT.match(text)
    if m is None:
        raise bad("missing front-matter")
    try:
        raw = yaml.safe_load(m.group(1) or "")
    except (yaml.YAMLError, ValueError) as e:  # ValueError: an out-of-range unquoted date
        raise bad(f"front-matter is not valid YAML: {type(e).__name__}") from e
    if not isinstance(raw, dict):
        raise bad("front-matter must be a mapping")

    def field(name: str, allowed: frozenset[str] | None = None) -> str:
        v = raw.get(name)
        if not isinstance(v, str) or not v.strip():
            raise bad(f"missing or empty label: {name}")
        if allowed is not None and v not in allowed:
            raise bad(f"invalid {name} {v!r} (want one of {sorted(allowed)})")
        return v

    title = field("title")
    source = field("source", SOURCES)
    conf = field("confidentiality", CONFIDENTIALITY)
    integrity = field("integrity", INTEGRITY)

    readers = raw.get("readers")
    if not isinstance(readers, list) or not readers or not all(isinstance(r, str) for r in readers):
        raise bad("readers must be a non-empty list of principal ids")
    if len(readers) > 1 and PUBLIC in readers:  # same rule as the firewall's annotation validation
        raise bad("readers token public cannot be combined with others")
    people = [r for r in readers if r != PUBLIC and not r.startswith("group:")]
    if people:  # access comes from groups and rules, never from a name (also for a position)
        raise bad(
            f"reader(s) {', '.join(sorted(people))} name a person: use a group (group:<name>);"
            " a position is a group such as group:ceo, a combination is a rule-based group"
        )
    unknown = [r for r in readers if r != PUBLIC and r not in known_principals]
    if unknown:
        raise bad(f"unknown reader principal(s): {', '.join(sorted(unknown))}")

    def optional(name: str) -> str | None:
        v = raw.get(name)
        if v is None:
            return None
        if name == "owner":
            if not isinstance(v, str) or not v.strip():
                raise bad("owner must be a non-empty string")
            return v
        if isinstance(v, date):  # YAML reads an unquoted 2026-01-15 as a date
            return v.isoformat()
        if not isinstance(v, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
            raise bad(f"{name} must be an ISO date (YYYY-MM-DD)")
        try:
            date.fromisoformat(v)
        except ValueError as e:
            raise bad(f"{name} is not a valid date") from e
        return v

    meta = DocMeta(
        title, source, conf, list(readers), integrity,
        optional("owner"), optional("effective"), optional("updated"),
    )  # fmt: skip
    return meta, text[m.end() :]
