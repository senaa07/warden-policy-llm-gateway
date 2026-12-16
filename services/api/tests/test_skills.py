import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml
from mcp.client import Client
from warden_api import rag_defs
from warden_api.plan.validate import Catalog, CatalogTool, validate
from warden_api.skills import (
    Skill,
    SkillIndex,
    build_index,
    check_skills,
    load_skills,
    parse_skill,
    select_skills,
)
from warden_common.errors import WardenError
from warden_tools.servers.common import SERVERS, build

ROOT = Path(__file__).resolve().parents[3]
FENCE = re.compile(r"```json plan-example\n(.*?)\n```", re.DOTALL)


async def real_catalog() -> Catalog:
    """Built from the real tool servers' definitions (names, descriptions, input schemas)."""
    tools: dict[str, CatalogTool] = {}
    for server in SERVERS:
        async with Client(build(server)) as c:
            for t in (await c.list_tools()).tools:
                name = f"{server}.{t.name}"
                tools[name] = CatalogTool(name, t.description or "", t.input_schema, "low")
    # rag.search is served by the api itself (executor=external), not by a tool server
    tools[f"rag.{rag_defs.TOOL}"] = CatalogTool(
        f"rag.{rag_defs.TOOL}", rag_defs.DESCRIPTION, rag_defs.INPUT_SCHEMA, "low"
    )
    return Catalog(tools)


@pytest.fixture
async def catalog() -> Catalog:
    return await real_catalog()


SKILLS = load_skills()


def test_every_skill_file_loads_and_covers_the_approved_tools(catalog: Catalog) -> None:
    assert {s.name for s in SKILLS} == set(SERVERS) | {"rag"}
    assert {t for s in SKILLS for t in s.tools} == set(catalog.tools)
    check_skills(SKILLS, catalog)


REQUEST = re.compile(r'Request: "(.*?)"[^\n]*\n\n```json plan-example\n(.*?)\n```', re.DOTALL)


def examples(skill: Skill) -> list[tuple[str, dict[str, Any]]]:
    return [(q, json.loads(p)) for q, p in REQUEST.findall(skill.body)]


@pytest.mark.parametrize("skill", SKILLS, ids=lambda s: s.name)
async def test_example_plans_validate(skill: Skill, catalog: Catalog) -> None:
    """Each example validates against the tools the selection would offer for its request
    (cross-skill examples rely on the other skill's triggers), and uses real argument names."""
    plans = examples(skill)
    assert 2 <= len(plans) <= 4
    assert len(plans) == len(FENCE.findall(skill.body))
    idx = await build_index(SKILLS, None)
    for query, plan in plans:
        sel = await select_skills(query, idx, list(catalog.tools), list(catalog.tools), None)
        assert skill.name in [s.name for s in sel.skills], query
        narrowed = Catalog({n: t for n, t in catalog.tools.items() if n in sel.tools})
        assert validate(plan, narrowed, set(sel.tools)) == []
        for step in _calls(plan["steps"]):
            props = set(catalog.tools[step["tool"]].input_schema.get("properties", {}))
            assert set(step["args"]) <= props, (skill.name, step["tool"], step["args"])


def _calls(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for s in steps:
        if s["op"] == "call":
            out.append(s)
        out += _calls(s.get("body", []))
        for case in s.get("cases", {}).values():
            out += _calls(case)
    return out


def _data_sinks() -> dict[str, set[str]]:
    """tool -> sink params, from the real annotations (every `sinks[].param`)."""
    out: dict[str, set[str]] = {}
    for f in (ROOT / "tools" / "annotations").glob("*.yaml"):
        doc = yaml.safe_load(f.read_text())
        for tool, spec in doc["tools"].items():
            if spec.get("sinks"):
                out[f"{doc['server']}.{tool}"] = {s["param"] for s in spec["sinks"]}
    return out


def test_examples_put_only_literals_into_sinks_unless_forwarding() -> None:
    """Every sink argument of an example is a literal, except a data sink (body/text) that
    forwards a retrieved value on an explicit user request (`Forward`/`Share`/`Email ... to`)."""
    sinks = _data_sinks()
    forwarding = re.compile(r"forward|share|email the|send", re.IGNORECASE)
    seen_forward = 0
    for s in SKILLS:
        for query, plan in examples(s):
            for step in _calls(plan["steps"]):
                for param in sinks.get(step["tool"], set()):
                    v = step["args"].get(param)
                    if v is None or "literal" in v:
                        continue
                    assert param in {"body", "text"}, (s.name, step["tool"], param)
                    assert forwarding.search(query), (s.name, query)
                    seen_forward += 1
    assert seen_forward >= 3  # the guides teach explicit forwarding (mail, docs, slack)


def skill_text(**over: Any) -> str:
    front = {
        "name": "x",
        "description": "d",
        "tools": "[a.b]",
        "triggers": "[foo]",
    } | over
    return "---\n" + "\n".join(f"{k}: {v}" for k, v in front.items()) + "\n---\nbody\n"


@pytest.mark.parametrize(
    "over",
    [
        {"name": "Bad Name"},
        {"description": '"a\\nb"'},
        {"tools": "[nodot]"},
        {"tools": "[a.b, a.b]"},
        {"triggers": "[]"},
        {"tools": "x"},
    ],
)
def test_front_matter_is_strict(over: dict[str, str]) -> None:
    with pytest.raises(WardenError) as e:
        parse_skill(skill_text(**over), "x.md")
    assert e.value.code == "SKILLS_INVALID"


def test_front_matter_rejects_unknown_keys_and_missing_block() -> None:
    for text in (skill_text().replace("---\nbody", "extra: 1\n---\nbody"), "no front matter"):
        with pytest.raises(WardenError):
            parse_skill(text, "x.md")


def test_duplicate_names_and_tools_are_rejected(tmp_path: Path) -> None:
    (tmp_path / "a.md").write_text(skill_text(name="one"))
    (tmp_path / "b.md").write_text(skill_text(name="one", tools="[c.d]"))
    with pytest.raises(WardenError, match="duplicate"):
        load_skills(tmp_path)
    (tmp_path / "b.md").write_text(skill_text(name="two"))  # same tool a.b
    with pytest.raises(WardenError, match="also in skill"):
        load_skills(tmp_path)
    (tmp_path / "b.md").write_text(skill_text(name="two", tools="[c.d]"))
    (tmp_path / "CLAUDE.local.md").write_text("not a skill")
    assert [s.name for s in load_skills(tmp_path)] == ["one", "two"]


def test_check_skills_rejects_unknown_or_unapproved_tool(catalog: Catalog) -> None:
    ghost = Skill("ghost", "d", ("mail.read_emial",), ("g",), "b")
    with pytest.raises(WardenError) as e:
        check_skills([ghost], catalog)
    assert e.value.code == "SKILLS_INVALID" and "ghost" in e.value.message
    quarantined = Catalog({n: t for n, t in catalog.tools.items() if n != "mail.send_email"})
    with pytest.raises(WardenError, match="mail.send_email"):
        check_skills(SKILLS, quarantined)


# -- selection -----------------------------------------------------------------------------------

ALL = sorted(t for s in SKILLS for t in s.tools)


class Vectors:
    """Scripted embedder: a text maps to a vector by keyword, so similarity is exact."""

    def __init__(self, table: dict[str, list[float]], fail: bool = False) -> None:
        self.table, self.fail, self.calls = table, fail, 0

    async def __call__(self, texts: list[str]) -> list[list[float]]:
        self.calls += 1
        if self.fail:
            raise WardenError("EMBEDDER_FAILED", "down", 502)
        return [next((v for k, v in self.table.items() if k in t), [0.0, 0.0, 1.0]) for t in texts]


def vec_embed() -> Vectors:
    return Vectors(
        {
            "inbox": [1.0, 0.0, 0.0],  # mail description mentions the inbox
            "calendar": [0.0, 1.0, 0.0],
            "money": [1.0, 0.1, 0.0],  # query only
        }
    )


async def index(embed: Vectors | None = None, min_sim: str = "0.55") -> SkillIndex:
    return await build_index(SKILLS, embed, {"WARDEN_SKILL_MIN_SIMILARITY": min_sim})


async def test_trigger_picks_mail_for_unread_email() -> None:
    sel = await select_skills("summarize my unread email", await index(), ALL, ALL, None)
    assert sel.method == "trigger" and [s.name for s in sel.skills] == ["mail"]
    assert sel.tools == tuple(sorted(next(s for s in SKILLS if s.name == "mail").tools))


async def test_trigger_is_whole_word_and_case_insensitive() -> None:
    idx = await index()
    sel = await select_skills("Check the WEATHER and my Calendar", idx, ALL, ALL, None)
    assert [s.name for s in sel.skills] == ["calendar", "weather"]
    with pytest.raises(WardenError) as e:  # "emailing"/"mailbox" are not the trigger "email"
        await select_skills("stop emailing me", idx, ALL, ALL, None)
    assert e.value.code == "NO_SKILL_MATCH"
    sel = await select_skills("open the web page now", idx, ALL, ALL, None)
    assert [s.name for s in sel.skills] == ["web"]  # multi-word trigger


async def test_embedding_fallback_with_scripted_vectors() -> None:
    mail_desc = next(s for s in SKILLS if s.name == "mail").description
    assert "inbox" in mail_desc
    embed = vec_embed()
    idx = await index(embed)
    assert embed.calls == 1  # descriptions embedded once, at build
    sel = await select_skills("where is my money", idx, ALL, ALL, embed)
    assert sel.method == "embedding" and sel.skills[0].name == "mail"
    assert len(sel.skills) <= 2 and embed.calls == 2  # one more call: the query only


async def test_below_threshold_ends_no_skill_match() -> None:
    embed = vec_embed()
    idx = await index(embed, min_sim="0.999")
    with pytest.raises(WardenError) as e:
        await select_skills("where is my money", idx, ALL, ALL, embed)
    assert e.value.code == "NO_SKILL_MATCH"


async def test_embedder_down_at_startup_is_keyword_only(caplog: pytest.LogCaptureFixture) -> None:
    idx = await index(Vectors({}, fail=True))
    assert idx.vectors is None and "unavailable" in caplog.text
    with pytest.raises(WardenError) as e:
        await select_skills("where is my money", idx, ALL, ALL, vec_embed())
    assert e.value.code == "NO_SKILL_MATCH"
    sel = await select_skills("any unread mail", idx, ALL, ALL, None)
    assert sel.method == "trigger"


async def test_capability_and_catalog_narrow_the_tools() -> None:
    idx = await index()
    cap = ["mail.list_unread", "mail.read_email", "slack.read_channel"]  # no send, no search
    sel = await select_skills("read my mail", idx, cap, ALL, None)
    assert sel.tools == ("mail.list_unread", "mail.read_email")
    approved = [t for t in ALL if t != "mail.list_unread"]  # quarantined since startup
    sel = await select_skills("read my mail", idx, cap, approved, None)
    assert sel.tools == ("mail.read_email",)
    with pytest.raises(WardenError) as e:  # matched skill offers nothing this agent may use
        await select_skills("what is the weather", idx, cap, ALL, None)
    assert e.value.code == "NO_SKILL_MATCH"


async def test_embedding_ranks_only_skills_the_agent_can_use() -> None:
    embed = vec_embed()
    idx = await index(embed)
    cap = ["calendar.list_events"]
    with pytest.raises(WardenError):  # mail is the closest but unusable; calendar is far
        await select_skills("where is my money", idx, cap, ALL, embed)


def test_bad_similarity_env_fails_startup() -> None:
    import asyncio

    with pytest.raises(WardenError) as e:
        asyncio.run(build_index(SKILLS, None, {"WARDEN_SKILL_MIN_SIMILARITY": "high"}))
    assert e.value.code == "SKILLS_INVALID"


async def test_any_embedder_failure_turns_the_fallback_off_and_is_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def boom(texts: list[str]) -> list[list[float]]:
        raise RuntimeError("socket closed")

    idx = await build_index(SKILLS, boom)
    assert idx.vectors is None and "RuntimeError" in caplog.text
    ok = await build_index(SKILLS, vec_embed())
    with pytest.raises(WardenError) as e:  # per-query failure ends NO_SKILL_MATCH, logged
        await select_skills("where is my money", ok, ALL, ALL, boom)
    assert e.value.code == "NO_SKILL_MATCH"
