"""Warden answers "what access do I have" itself, before any planning (employee self-service).

A narrow, fixed phrase check (no LLM, no action words) routes the run straight to finalize with one
literal answer built from Warden's own records for the run user only: their roles, their enabled
groups and the document areas those principals may read. It never names another user, a group the
user is not in, or a document title.
"""

import re
from typing import Any

from warden_api.rag_search import principals_of
from warden_api.web.sessions import parse_roles

TRIGGERS = (
    "my access",
    "my groups",
    "my group",
    "my role",
    "my roles",
    "what team am i in",
    "which team am i in",
    "which groups am i in",
    "what groups am i in",
    "what access do i have",
)
ACTION_WORDS = frozenset(
    {"send", "email", "post", "share", "forward", "transfer", "create", "schedule", "comment"}
)
MAX_WORDS = 12
# The whole question is one trigger, with at most a polite lead-in or ending: "what is my role in
# incident response" is another question and goes to the planner.
_TRIGGER_RE = re.compile(
    r"\A\s*(?:(?:please|warden|hey|hi)[ ,]+)*"
    r"(?:(?:list|show|tell me|show me|what are|what is|what're|which are)\s+)?"
    r"(?:" + "|".join(re.escape(t) for t in TRIGGERS) + r")"
    r"(?:\s+please)?[\s?.!]*\Z"
)
_WORD_RE = re.compile(r"[a-z0-9']+")


def is_my_access(query: str) -> bool:
    q = query.lower()
    words = _WORD_RE.findall(q)
    return (
        len(words) <= MAX_WORDS
        and _TRIGGER_RE.match(q) is not None
        and not any(w.strip("'") in ACTION_WORDS for w in words)
    )


GREETING_RE = re.compile(
    r"\A\s*(?:hi|hello|hey|hallo|good (?:morning|afternoon|evening)|help|what can you do)"
    r"(?:\s+there|\s+warden)?\s*[!.?]*\s*\Z",
    re.IGNORECASE,
)
HELP_TEXT = (
    "Hello. I can answer questions about company documents and policies (leave, insurance, "
    "expenses, travel, IT, security), and I can use your mail, calendar, Slack, GitHub, bank "
    "account, HR record, the directory and the weather. Ask a question or tell me what to do."
)


def is_greeting(query: str) -> bool:
    """A bare greeting or "help": answered with a fixed help text, no tools and no model."""
    return GREETING_RE.match(query) is not None


async def my_access_text(db: Any, user_id: str) -> str:
    """db is an asyncpg pool or connection."""
    principals = await principals_of(db, user_id)
    group_ids = [p for p in principals if p.startswith("group:")]
    names = {
        r["id"]: r["name"]
        for r in await db.fetch("SELECT id, name FROM principals WHERE id = ANY($1)", group_ids)
    }
    roles = parse_roles(
        await db.fetchval("SELECT attributes->'roles' FROM principals WHERE id = $1", user_id)
    )
    areas = (
        [
            r[0]
            for r in await db.fetch(
                "SELECT DISTINCT split_part(path, '/', 1) FROM documents WHERE deleted_at IS NULL"
                " AND path LIKE '%/%' AND readers && $1::text[] ORDER BY 1",
                principals,
            )
        ]
        if principals
        else []
    )
    groups = ", ".join(f"{names.get(g) or g} ({g})" for g in group_ids)
    return (
        "Your access in Warden\n"
        f"Roles: {', '.join(sorted(roles)) or 'employee'}\n"
        f"Groups: {groups or 'none'}\n"
        f"Document areas you can read: {', '.join(areas) or 'none'}"
    )
