"""Planner skills: pick the few tools the planner sees, so it plans right the first time.

A skill is a Markdown file (`skills/*.md`): strict front matter (`name`, `description`, `tools`,
`triggers`) and a body (when to use each tool, argument conventions, safe patterns, example plans).
Selection runs on the TRUSTED user query only, before the planner is called:

1. Deterministic: case-insensitive whole-word / phrase trigger match -> every matched skill. The
   trigger `#` matches a channel mention such as `#infra`.
2. Added: the skills named by `areas` (the topic check's guess, skill names) and always `rag`
   (the company documents), when the agent may use its tool: a trigger word is only a hint ("who
   approves an invoice of 60,000 EUR" says EUR but asks about a rule), and without the search the
   planner can only refuse. There is no embedding guess any more.
3. No usable tool left: the run ends `NO_SKILL_MATCH` (fail closed).

Tools offered = selected skills' tools, intersected with the agent's capability and the approved
catalog (a tool quarantined after startup drops out here: the catalog is the source of truth).
"""

import re
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any

import yaml
from warden_common.errors import WardenError

from warden_api.plan.validate import Catalog

DEFAULT_SKILL = "rag"  # always offered

_NAME = re.compile(r"\A[a-z][a-z0-9_]{0,31}\Z")
_TOOL = re.compile(r"\A[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*\Z")
_KEYS = {"name", "description", "tools", "triggers"}
_FRONT = re.compile(r"\A---\n(.*?)\n---\n(.*)\Z", re.DOTALL)


def _invalid(where: str, why: str) -> WardenError:
    return WardenError("SKILLS_INVALID", f"skill {where}: {why}", 503)


@dataclass(frozen=True)
class Skill:
    name: str
    description: str
    tools: tuple[str, ...]
    triggers: tuple[str, ...]
    body: str


@dataclass(frozen=True)
class Selection:
    skills: tuple[Skill, ...]
    tools: tuple[str, ...]
    method: str  # trigger (a trigger or an area matched) | default (only rag)


def _str_list(raw: Any, key: str, where: str) -> tuple[str, ...]:
    if not (isinstance(raw, list) and raw and all(isinstance(v, str) and v.strip() for v in raw)):
        raise _invalid(where, f"'{key}' must be a non-empty list of non-empty strings")
    return tuple(v.strip() for v in raw)


def parse_skill(text: str, where: str) -> Skill:
    m = _FRONT.match(text)
    if m is None:
        raise _invalid(where, "missing front matter")
    try:
        front = yaml.safe_load(m.group(1))
    except yaml.YAMLError as e:
        raise _invalid(where, "front matter is not valid YAML") from e
    if not isinstance(front, dict) or set(front) != _KEYS:
        raise _invalid(where, f"front matter keys must be exactly {sorted(_KEYS)}")
    name, desc = front["name"], front["description"]
    if not (isinstance(name, str) and _NAME.match(name)):
        raise _invalid(where, "'name' must match [a-z][a-z0-9_]{0,31}")
    if not (isinstance(desc, str) and desc.strip() and "\n" not in desc.strip()):
        raise _invalid(where, "'description' must be one non-empty line")
    tools = _str_list(front["tools"], "tools", where)
    if not all(_TOOL.match(t) for t in tools) or len(set(tools)) != len(tools):
        raise _invalid(where, "'tools' must be unique server.tool names")
    triggers = tuple(t.lower() for t in _str_list(front["triggers"], "triggers", where))
    body = m.group(2).strip()
    if not body:
        raise _invalid(where, "empty body")
    return Skill(name, desc.strip(), tools, triggers, body)


def load_skills(directory: Traversable | Path | None = None) -> list[Skill]:
    """Parse every `*.md` in the directory (default: the packaged skills). Duplicate skill names
    or tools across skills are rejected."""
    root = directory if directory is not None else resources.files("warden_api").joinpath("skills")
    skills = [
        parse_skill(f.read_text("utf-8"), f.name)
        for f in sorted(root.iterdir(), key=lambda p: p.name)
        if re.fullmatch(r"[a-z][a-z0-9_]*\.md", f.name)  # not CLAUDE.local.md and the like
    ]
    names: set[str] = set()
    owners: dict[str, str] = {}
    for s in skills:
        if s.name in names:
            raise _invalid(s.name, "duplicate skill name")
        names.add(s.name)
        for t in s.tools:
            if t in owners:
                raise _invalid(s.name, f"tool {t} is also in skill {owners[t]}")
            owners[t] = s.name
    return skills


def check_skills(skills: Sequence[Skill], catalog: Catalog) -> None:
    """Startup check: every skill tool exists in the approved catalog (api not ready otherwise)."""
    for s in skills:
        for t in s.tools:
            if catalog.get(t) is None:
                raise _invalid(s.name, f"tool {t} is not an approved tool")


@dataclass
class SkillIndex:
    skills: list[Skill]


def _trigger_re(trigger: str) -> re.Pattern[str]:
    if trigger == "#":  # a channel mention: "#infra"
        return re.compile(r"(?<!\w)#\w")
    if trigger == "@":  # an email address
        return re.compile(r"[\w.+-]+@[\w-]+\.\w")
    words = r"\s+".join(re.escape(w) for w in trigger.split())
    return re.compile(rf"(?<!\w){words}(?!\w)", re.IGNORECASE)


def _no_match(why: str) -> WardenError:
    return WardenError("NO_SKILL_MATCH", f"no planner skill fits this request ({why})", 422)


async def select_skills(
    query: str,
    index: SkillIndex,
    capability_tools: Collection[str],
    approved_tools: Collection[str],
    areas: Collection[str] = (),
) -> Selection:
    """Raises NO_SKILL_MATCH when no offered tool remains. An unknown area is ignored."""
    usable = set(capability_tools) & set(approved_tools)

    matched = [
        s
        for s in index.skills
        if s.name in areas or any(_trigger_re(t).search(query) for t in s.triggers)
    ]
    method = "trigger" if matched else "default"  # the values plans.skills_method allows
    matched += [s for s in index.skills if s.name == DEFAULT_SKILL and s not in matched]
    if not matched:
        raise _no_match("no trigger, no default skill")
    # a skill with no usable tool is left out: its guide would describe tools a plan may not name
    offered = tuple(s for s in matched if usable & set(s.tools))
    if not offered:
        raise _no_match("the matched skills offer no tool this agent may use")
    tools = tuple(sorted({t for s in offered for t in s.tools if t in usable}))
    return Selection(offered, tools, method)
