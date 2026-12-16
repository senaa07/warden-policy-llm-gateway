"""Planner skills: pick the few tools the planner sees, so it plans right the first time.

A skill is a Markdown file (`skills/*.md`): strict front matter (`name`, `description`, `tools`,
`triggers`) and a body (when to use each tool, argument conventions, safe patterns, example plans).
Selection runs on the TRUSTED user query only, before the planner is called:

1. Deterministic: case-insensitive whole-word / phrase trigger match -> every matched skill.
2. Fallback (no trigger matched): among the skills that have at least one tool the agent may use
   (capability and approved catalog; user-approved, so unusable skills cannot take a top-2 slot),
   cosine similarity of the query embedding (gateway `embedder`
   key, local model) against each skill `description`; top 2 at or above
   `WARDEN_SKILL_MIN_SIMILARITY` (default 0.55; a calibration knob, tune it against real queries).
3. Still nothing, or no usable tool left: the run ends `NO_SKILL_MATCH` (fail closed).

Tools offered = selected skills' tools, intersected with the agent's capability and the approved
catalog (a tool quarantined after startup drops out here: the catalog is the source of truth).
Skill descriptions are embedded once at startup. If the embedder is down then, the fallback stays
unavailable (logged) and only trigger matching works until the api restarts.
"""

import logging
import math
import os
import re
from collections.abc import Awaitable, Callable, Collection, Sequence
from dataclasses import dataclass, field
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any

import yaml
from warden_common.errors import WardenError

from warden_api.plan.validate import Catalog

log = logging.getLogger(__name__)

DEFAULT_MIN_SIMILARITY = 0.55
TOP_K = 2
Embed = Callable[[list[str]], Awaitable[list[list[float]]]]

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
    method: str  # trigger | embedding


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


def _min_similarity(raw: str | None) -> float:
    if raw is None or not raw.strip():
        return DEFAULT_MIN_SIMILARITY
    try:
        v = float(raw)
    except ValueError:
        v = math.nan
    if not 0.0 <= v <= 1.0:
        raise WardenError("SKILLS_INVALID", "WARDEN_SKILL_MIN_SIMILARITY must be in [0, 1]", 503)
    return v


@dataclass
class SkillIndex:
    skills: list[Skill]
    min_similarity: float = DEFAULT_MIN_SIMILARITY
    vectors: dict[str, list[float]] | None = field(default=None, repr=False)  # None: no fallback


async def build_index(
    skills: list[Skill], embed: Embed | None, env: dict[str, str] | None = None
) -> SkillIndex:
    """Embed the descriptions once. An unavailable embedder is logged, never hidden: the fallback
    is then off and queries without a trigger end NO_SKILL_MATCH."""
    e = os.environ if env is None else env
    index = SkillIndex(skills, _min_similarity(e.get("WARDEN_SKILL_MIN_SIMILARITY")))
    if embed is None:
        log.error("skill embedding fallback unavailable: no embedder configured")
        return index
    try:
        vecs = await embed([s.description for s in skills])
    except Exception as err:  # noqa: BLE001 - any embedder failure turns the fallback off, logged
        log.error(
            "skill embedding fallback unavailable: %s", getattr(err, "code", type(err).__name__)
        )
        return index
    if len(vecs) != len(skills):
        log.error("skill embedding fallback unavailable: embedder returned a wrong count")
        return index
    index.vectors = {s.name: v for s, v in zip(skills, vecs, strict=True)}
    return index


def _trigger_re(trigger: str) -> re.Pattern[str]:
    words = r"\s+".join(re.escape(w) for w in trigger.split())
    return re.compile(rf"(?<!\w){words}(?!\w)", re.IGNORECASE)


def _cosine(a: Sequence[float], b: Sequence[float]) -> float:
    if len(a) != len(b):
        return 0.0
    na, nb = math.sqrt(sum(x * x for x in a)), math.sqrt(sum(x * x for x in b))
    if na == 0 or nb == 0:
        return 0.0
    return sum(x * y for x, y in zip(a, b, strict=True)) / (na * nb)


def _no_match(why: str) -> WardenError:
    return WardenError("NO_SKILL_MATCH", f"no planner skill fits this request ({why})", 422)


async def select_skills(
    query: str,
    index: SkillIndex,
    capability_tools: Collection[str],
    approved_tools: Collection[str],
    embed: Embed | None,
) -> Selection:
    """Raises NO_SKILL_MATCH when nothing matches or no offered tool remains."""
    usable = set(capability_tools) & set(approved_tools)

    def tools_of(skills: Sequence[Skill]) -> tuple[str, ...]:
        return tuple(sorted({t for s in skills for t in s.tools if t in usable}))

    matched = [s for s in index.skills if any(_trigger_re(t).search(query) for t in s.triggers)]
    method = "trigger"
    if not matched:
        method = "embedding"
        matched = await _by_embedding(query, index, usable, embed)
    if not matched:
        raise _no_match("no trigger, no similar skill")
    tools = tools_of(matched)
    if not tools:
        raise _no_match("the matched skills offer no tool this agent may use")
    return Selection(tuple(matched), tools, method)


async def _by_embedding(
    query: str, index: SkillIndex, usable: set[str], embed: Embed | None
) -> list[Skill]:
    if index.vectors is None or embed is None:
        log.error("no trigger matched and the embedding fallback is unavailable")
        return []
    try:
        (qv,) = await embed([query])
    except Exception as e:  # noqa: BLE001 - fail closed (NO_SKILL_MATCH), logged
        log.error("embedding fallback failed: %s", getattr(e, "code", type(e).__name__))
        return []
    scored = sorted(
        (
            (_cosine(qv, index.vectors[s.name]), s)
            for s in index.skills
            if s.name in index.vectors and usable.intersection(s.tools)
        ),
        key=lambda p: (-p[0], p[1].name),
    )
    return [s for score, s in scored[:TOP_K] if score >= index.min_similarity]
