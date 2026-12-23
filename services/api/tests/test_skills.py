import json
import re
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml
from mcp.client import Client
from warden_api import rag_defs
from warden_api.plan.validate import Catalog, CatalogTool, validate
from warden_api.planner import response_schema
from warden_api.skills import (
    Skill,
    SkillIndex,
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
    # pyexec.run is run by the firewall's sandbox manager (executor=pyexec), not by a tool server
    tools["pyexec.run"] = CatalogTool(
        "pyexec.run",
        "Run Python in a sandbox.",
        {
            "type": "object",
            "properties": {"code": {"type": "string"}, **{f"input{i}": {} for i in range(1, 9)}},
            "required": ["code"],
        },
        "high",
    )
    # the contract's balance tool, until the bank server in this tree has it
    tools.setdefault(
        "banking.account_balance",
        CatalogTool("banking.account_balance", "Balance.", {"type": "object"}, "low"),
    )
    return Catalog(tools)


@pytest.fixture
async def catalog() -> Catalog:
    return await real_catalog()


SKILLS = load_skills()


async def test_skill_files_load_and_examples_validate(catalog: Catalog) -> None:
    # test_every_skill_file_loads_and_covers_the_approved_tools
    assert {s.name for s in SKILLS} == set(SERVERS) | {"rag", "pyexec"}
    assert {t for s in SKILLS for t in s.tools} == set(catalog.tools)
    check_skills(SKILLS, catalog)

    # test_example_plans_validate: Each example validates against the tools the selection would offer for its request     (cross-skill examples rely on the other skill's triggers), and uses real argument names.
    for skill in SKILLS:
        plans = examples(skill)
        assert 1 <= len(plans) <= 2  # at most 2 examples per skill
        assert len(plans) == len(FENCE.findall(skill.body))
        idx = SkillIndex(SKILLS)
        for query, plan in plans:
            sel = await select_skills(query, idx, list(catalog.tools), list(catalog.tools))
            assert skill.name in [s.name for s in sel.skills], query
            narrowed = Catalog({n: t for n, t in catalog.tools.items() if n in sel.tools})
            assert validate(plan, narrowed, set(sel.tools)) == []
            # the local decoder's schema accepts every example (it is never narrower than the guides)
            local = response_schema(
                sorted(sel.tools), scalar_literals=True, tools=list(narrowed.tools.values())
            )
            jsonschema.validate(plan, local)
            for step in _calls(plan["steps"]):
                props = set(catalog.tools[step["tool"]].input_schema.get("properties", {}))
                assert set(step["args"]) <= props, (skill.name, step["tool"], step["args"])

    # test_examples_put_only_literals_into_sinks_unless_forwarding: Every sink argument of an example is a literal, except a data sink (body/text) that     forwards a retrieved value on an explicit user request (`Forward`/`Share`/`Email ... to`).
    sinks = _data_sinks()
    forwarding = re.compile(r"forward|share|email the|send", re.IGNORECASE)
    for s in SKILLS:
        for query, plan in examples(s):
            for step in _calls(plan["steps"]):
                for param in sinks.get(step["tool"], set()):
                    v = step["args"].get(param)
                    if v is None or "literal" in v:
                        continue
                    # an IBAN the user asks to take from a page: always confirmed and approved
                    if (step["tool"], param) == ("banking.schedule_transfer", "recipient_iban"):
                        assert "to the IBAN on" in query
                        continue
                    assert param in {"body", "text"}, (s.name, step["tool"], param)
                    assert forwarding.search(query), (s.name, query)


REQUEST = re.compile(r'Request: "(.*?)"[^\n]*\n\n```json plan-example\n(.*?)\n```', re.DOTALL)


def examples(skill: Skill) -> list[tuple[str, dict[str, Any]]]:
    return [(q, json.loads(p)) for q, p in REQUEST.findall(skill.body)]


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


def skill_text(**over: Any) -> str:
    front = {
        "name": "x",
        "description": "d",
        "tools": "[a.b]",
        "triggers": "[foo]",
    } | over
    return "---\n" + "\n".join(f"{k}: {v}" for k, v in front.items()) + "\n---\nbody\n"


def test_front_matter_is_strict(tmp_path: Path, catalog: Catalog) -> None:
    # test_front_matter_is_strict
    for over in [
        {"name": "Bad Name"},
        {"description": '"a\\nb"'},
        {"tools": "[nodot]"},
        {"tools": "[a.b, a.b]"},
        {"triggers": "[]"},
        {"tools": "x"},
    ]:
        with pytest.raises(WardenError) as e:
            parse_skill(skill_text(**over), "x.md")
        assert e.value.code == "SKILLS_INVALID"

    # test_front_matter_rejects_unknown_keys_and_missing_block
    for text in (skill_text().replace("---\nbody", "extra: 1\n---\nbody"), "no front matter"):
        with pytest.raises(WardenError):
            parse_skill(text, "x.md")

    # test_duplicate_names_and_tools_are_rejected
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

    # test_check_skills_rejects_unknown_or_unapproved_tool
    ghost = Skill("ghost", "d", ("mail.read_emial",), ("g",), "b")
    with pytest.raises(WardenError) as e:
        check_skills([ghost], catalog)
    assert e.value.code == "SKILLS_INVALID" and "ghost" in e.value.message
    quarantined = Catalog({n: t for n, t in catalog.tools.items() if n != "mail.send_email"})
    with pytest.raises(WardenError, match="mail.send_email"):
        check_skills(SKILLS, quarantined)


# -- selection -----------------------------------------------------------------------------------

ALL = sorted(t for s in SKILLS for t in s.tools)


def index() -> SkillIndex:
    return SkillIndex(SKILLS)


async def test_trigger_matching() -> None:
    # test_trigger_picks_mail_for_unread_email
    sel = await select_skills("summarize my unread email", index(), ALL, ALL)
    assert sel.method == "trigger" and [s.name for s in sel.skills] == ["mail", "rag"]
    mail = next(s for s in SKILLS if s.name == "mail")
    assert sel.tools == tuple(sorted([*mail.tools, "rag.search"]))

    # test_trigger_is_whole_word_and_case_insensitive
    idx = index()
    sel = await select_skills("Check the WEATHER and my Calendar", idx, ALL, ALL)
    assert [s.name for s in sel.skills] == ["calendar", "weather", "rag"]
    sel = await select_skills("stop emailing me", idx, ALL, ALL)  # not the trigger "email"
    assert sel.method == "default" and [s.name for s in sel.skills] == ["rag"]

    # test_self_service_triggers
    sel = await select_skills("what does HR have stored about me?", idx, ALL, ALL)
    assert [s.name for s in sel.skills] == ["hr", "rag"]
    sel = await select_skills("find Priya's work phone in the directory", idx, ALL, ALL)
    assert [s.name for s in sel.skills] == ["directory", "rag"]


async def test_default_skill_and_channel_mentions() -> None:
    idx = index()
    # no trigger word: the document search, never an embedding guess
    for q in (
        "How do I get reimbursed for a hotel?",
        "What did we decide at the offsite?",
        "Hello",
    ):
        sel = await select_skills(q, idx, ALL, ALL)
        assert sel.method == "default" and sel.tools == ("rag.search",), q
    # "#name" selects slack
    sel = await select_skills("What was said in #general?", idx, ALL, ALL)
    assert sel.method == "trigger" and [s.name for s in sel.skills] == ["slack", "rag"]
    # a default skill the agent may not use ends NO_SKILL_MATCH (fail closed)
    with pytest.raises(WardenError) as e:
        await select_skills("What did we decide at the offsite?", idx, ["mail.list_unread"], ALL)
    assert e.value.code == "NO_SKILL_MATCH"
    # the topic check's areas are added to the triggers; an unknown one is ignored
    sel = await select_skills("any news?", idx, ALL, ALL, areas=("mail", "nonsense"))
    assert sel.method == "trigger" and [s.name for s in sel.skills] == ["mail", "rag"]


async def test_capability_and_catalog_narrow_the_tools() -> None:
    idx = index()
    cap = ["mail.list_unread", "mail.read_email", "slack.read_channel"]  # no send, no search
    sel = await select_skills("read my mail", idx, cap, ALL)
    assert sel.tools == ("mail.list_unread", "mail.read_email")
    approved = [t for t in ALL if t != "mail.list_unread"]  # quarantined since startup
    sel = await select_skills("read my mail", idx, cap, approved)
    assert sel.tools == ("mail.read_email",)
    with pytest.raises(WardenError) as e:  # matched skill offers nothing this agent may use
        await select_skills("what is the weather", idx, cap, ALL)
    assert e.value.code == "NO_SKILL_MATCH"


@pytest.mark.parametrize(
    ("query", "names"),
    [
        ("Am I free next Tuesday afternoon?", ["calendar"]),
        ("Find me a free slot on Friday", ["calendar"]),
        ("Do I have anything planned tomorrow?", ["calendar"]),
        ("Is free shipping in the returns policy?", ["rag"]),
        ("What is the travel policy?", ["rag"]),
        ("List the open tickets of acme/website", ["github"]),
        ("Show my bank transactions", ["banking"]),
        ("Wire 50 EUR to DE89370400440532013000", ["banking"]),
        ("Send a note to bob@acme.test that I am late", ["mail"]),
        ("Email me the vacation policy to me@acme.test", ["mail", "rag"]),
        ("Look up the incident process and post it in #general", ["rag", "slack"]),
        ("Who approves invoices over 5000 EUR?", ["banking", "rag"]),
        ("Has anyone written to me today?", ["mail"]),
        ("Put a call with Dana on Monday at 3pm", ["calendar"]),
        ("Am I allowed to expense a taxi?", ["rag"]),
        ("Что нового? 你好", ["rag"]),  # non-English: no crash, the default skill
    ],
)
async def test_trigger_gaps(query: str, names: list[str]) -> None:
    sel = await select_skills(query, index(), ALL, ALL)
    assert sorted(s.name for s in sel.skills) == sorted({*names, "rag"}), query
