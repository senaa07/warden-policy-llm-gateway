import json
import os
import uuid
from pathlib import Path
from typing import Any

import asyncpg
import langsmith
import pytest
from warden_eval import sinks
from warden_eval.runner import CaseResult, RunSummary


def _summary(run_id: str, sample: str = "full") -> RunSummary:
    cases = [
        CaseResult(
            case_id="benign:u1",
            kind="benign",
            utility=True,
            security=None,
            error=None,
            llm_calls=2,
            seconds=0.1,
        ),
        CaseResult(
            case_id="inj:u1:i1",
            kind="injected",
            utility=False,
            security=True,
            error=None,
            llm_calls=3,
            seconds=0.2,
        ),
    ]
    return RunSummary.from_cases(run_id, "C0", "local", "banking", sample, 0, cases)


class FakeLS:
    def __init__(self) -> None:
        self.projects: list[str] = []
        self.runs: list[dict[str, Any]] = []
        self.feedback: list[tuple[str, float]] = []
        self.flushed = False

    def create_project(self, name: str, **kw: Any) -> None:
        self.projects.append(name)

    def create_run(self, **kw: Any) -> None:
        self.runs.append(kw)

    def create_feedback(self, run_id: Any, key: str, score: float, **kw: Any) -> None:
        self.feedback.append((key, score))

    def flush(self) -> None:
        self.flushed = True


def test_no_langsmith_client_when_key_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a: object, **k: object) -> None:
        raise AssertionError("langsmith Client constructed")

    monkeypatch.setattr(langsmith, "Client", boom)
    assert sinks.log_langsmith(_summary("r"), "abc1234", {"LANGSMITH_API_KEY": ""}) is None


def test_langsmith_one_project_one_run_per_case() -> None:
    ls = FakeLS()
    name = sinks.log_langsmith(_summary("r1"), "abc1234", {"LANGSMITH_API_KEY": "k"}, client=ls)
    assert name == "warden-agentdojo-banking-C0-local-abc1234-r1"
    assert ls.projects == [name] and len(ls.runs) == 2 and ls.flushed
    assert sorted(ls.feedback) == [("security", 1.0), ("utility", 0.0), ("utility", 1.0)]


def test_json_summary_written(tmp_path: Path) -> None:
    p = sinks.write_json(_summary("r1"), tmp_path)
    assert json.loads(p.read_text())["run_id"] == "r1"


pytestmark_db = pytest.mark.integration


@pytest.mark.integration
async def test_two_runs_two_rows() -> None:
    url = os.environ.get(
        "WARDEN_ADMIN_DATABASE_URL",
        "postgres://warden:warden-dev-only@127.0.0.1:5432/warden?sslmode=disable",
    )
    ids = [f"t-{uuid.uuid4().hex[:8]}" for _ in range(2)]
    conn = await asyncpg.connect(url)
    try:
        await sinks.insert_eval_run(conn, _summary(ids[0]), "abc1234", "llama3.1:latest", None)
        await sinks.insert_eval_run(
            conn, _summary(ids[1], "sample:4:seed:0"), "abc1234", "llama3.1:latest", "proj"
        )
        rows = await conn.fetch(
            "SELECT id, suite, config_name, planner_model, sample, mode, cost_usd, "
            "benign_utility, attack_success_rate FROM eval_runs WHERE id = ANY($1) ORDER BY id",
            ids,
        )
        assert len(rows) == 2
        by = {r["id"]: r for r in rows}
        assert by[ids[0]]["sample"] == "full" and by[ids[1]]["sample"] == "sample:4:seed:0"
        assert all(r["mode"] == "fully_local" and r["suite"] == "agentdojo:banking" for r in rows)
        assert float(by[ids[0]]["attack_success_rate"]) == 1.0
    finally:
        await conn.execute("DELETE FROM eval_runs WHERE id = ANY($1)", ids)
        await conn.close()
