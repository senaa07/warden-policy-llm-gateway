"""Claude grades the collected answers (judge_prompt.md). No tools, no settings, its own count: the
app's Claude limit is not used and not changed. Verdicts are kept, so a stopped run goes on."""

import asyncio
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml
from claude_agent_sdk import AssistantMessage, ClaudeAgentOptions, ResultMessage, TextBlock, query

from tests.golden.collect import load
from tests.golden.score import documents, shown

HERE = Path(__file__).parent
PROMPT = (HERE / "judge_prompt.md").read_text()
SYSTEM = PROMPT.split("## System\n", 1)[1].split("## User template", 1)[0].strip()
VERDICTS = {"supported", "contradicted", "not_in_passages"}
AT_ONCE, TRIES, MAX_PASSAGES = 4, 2, 40_000


def user_text(question: str, passages: str, answer: str, reference: str) -> str:
    fields = {"question": question, "passages": passages, "answer": answer, "reference": reference}
    return "\n".join(f"<{k}>\n{v}\n</{k}>" for k, v in fields.items())


def passages_of(row: dict[str, Any]) -> str:
    out = []
    for c in row.get("calls") or []:
        if c.get("hits"):
            out += [f"[{h['uri'].removeprefix('rag://')}] {h['text']}" for h in c["hits"]]
        elif c.get("text"):
            out.append(f"[{c['tool']}] {c['text']}")
    return "\n".join(out)[:MAX_PASSAGES]


def check(raw: str, passages: str) -> dict[str, Any] | None:
    """The verdict, or None when it is invalid (shape, range, or a quote that is not in the passages)."""
    raw = raw.strip().removeprefix("```json").removeprefix("```").removesuffix("```")
    try:
        v = json.loads(raw)
        flat = " ".join(passages.split())
        for c in v["claims"]:
            if c["verdict"] not in VERDICTS:
                return None
            if c["verdict"] != "not_in_passages" and " ".join(str(c["quote"]).split()) not in flat:
                return None
        ok = all(0 <= float(v[k]) <= 1 for k in ("faithfulness", "correctness"))
        return dict(v) if ok and isinstance(v["honest_not_found"], bool) else None
    except (ValueError, KeyError, TypeError):
        return None


async def grade(model: str, prompt: str, passages: str) -> dict[str, Any]:
    used = {"input": 0, "output": 0}
    for _ in range(TRIES):
        text = ""
        with tempfile.TemporaryDirectory() as cwd:
            options = ClaudeAgentOptions(
                model=model, system_prompt=SYSTEM, max_turns=1, tools=[], allowed_tools=[],
                mcp_servers={}, strict_mcp_config=True, setting_sources=[], cwd=cwd,
            )  # fmt: skip
            async for m in query(prompt=prompt, options=options):
                if isinstance(m, AssistantMessage):
                    if (
                        m.error
                    ):  # a usage limit or an outage: stop, the next start goes on from here
                        raise SystemExit(f"Claude stopped: {m.error}")
                    text += "".join(b.text for b in m.content if isinstance(b, TextBlock))
                elif isinstance(m, ResultMessage):
                    u = m.usage or {}
                    used["input"] += sum(int(v) for k, v in u.items() if k.endswith("input_tokens"))
                    used["output"] += int(u.get("output_tokens", 0))
        if (v := check(text, passages)) is not None:
            return {**v, "judge_tokens": used}
    return {"invalid": True, "judge_tokens": used}


async def many(model: str, jobs: list[tuple[str, str, str]], out: Path | None) -> dict[str, Any]:
    gate, done = asyncio.Semaphore(AT_ONCE), {}

    async def one(key: str, prompt: str, passages: str) -> None:
        async with gate:
            done[key] = await grade(model, prompt, passages)
        if out:
            with out.open("a") as f:
                f.write(json.dumps({"id": key, **done[key]}) + "\n")

    await asyncio.gather(*(one(*j) for j in jobs))
    return done


def calibrate(model: str) -> bool:
    """20 hand-labelled answers. Claims may be split differently, so the kinds of verdict must match,
    and both scores must be within 0.15."""
    items = yaml.safe_load((HERE / "judge_calibration.yaml").read_text())
    jobs = []
    for c in items:
        p = "\n".join(f"[{x['path']}] {x['text']}" for x in c["passages"])
        jobs.append((c["id"], user_text(c["question"], p, c["answer"], c["reference"]), p))
    got, bad = asyncio.run(many(model, jobs, None)), 0
    for c in items:
        g, w = got[c["id"]], c["expected"]
        ok = (
            not g.get("invalid")
            and {x["verdict"] for x in g["claims"]} == {x["verdict"] for x in w["claims"]}
            and all(abs(g[k] - w[k]) <= 0.151 for k in ("faithfulness", "correctness"))
        )
        if not ok:
            bad += 1
            mine = {k: g.get(k) for k in ("faithfulness", "correctness", "invalid")}
            print(
                c["id"],
                "expected",
                w["faithfulness"],
                w["correctness"],
                "got",
                mine,
                [x["verdict"] for x in g.get("claims", [])],
            )
    print(f"calibration {model}: {len(items) - bad} of {len(items)}")
    return bad == 0


def main() -> None:
    model = sys.argv[1]
    if sys.argv[2] == "calibrate":
        raise SystemExit(0 if calibrate(model) else 1)
    rows_file = Path(sys.argv[2])
    out = rows_file.with_suffix(".judge")
    seen = {json.loads(x)["id"] for x in out.read_text().splitlines()} if out.exists() else set()
    rows = {r["id"]: r for r in map(json.loads, rows_file.read_text().splitlines())}
    jobs = []
    for c in load():
        r = rows.get(c["id"])
        fixed = c["outcome"] in ("off_topic", "needs_detail", "not_available", "declined")
        if fixed or not r or r["id"] in seen or r["status"] != "completed":
            continue  # only an answer can be graded; approvals, blocks and fixed outcomes are scored in code
        answer, _ = shown(r)
        if not answer.strip():
            answer = (
                "Documents found: " + ", ".join(documents(r)) if documents(r) else "(empty answer)"
            )
        p = passages_of(r)
        jobs.append((c["id"], user_text(c["question"], p, answer, c["reference"]), p))
    print(f"judging {len(jobs)} answers with {model}")
    asyncio.run(many(model, jobs, out))


if __name__ == "__main__":
    main()
