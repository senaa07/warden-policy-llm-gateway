import asyncio
import contextlib
import json
import uuid
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import asyncpg
import langsmith
import pytest
from warden_eval import sinks
from warden_eval.env import load_env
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
        self.sessions: set[Any] = set()
        self.flushed = False

    def create_project(self, name: str, **kw: Any) -> Any:
        self.projects.append(name)
        return SimpleNamespace(id="sess-1")

    def create_run(self, **kw: Any) -> None:
        self.runs.append(kw)

    def create_feedback(
        self, run_id: Any, key: str, score: float, session_id: Any = None, **kw: Any
    ) -> None:
        self.feedback.append((key, score))
        self.sessions.add(session_id)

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
    assert ls.sessions == {"sess-1"}  # feedback is tied to the project
    assert sorted(ls.feedback) == [("security", 1.0), ("utility", 0.0), ("utility", 1.0)]


def test_json_summary_written(tmp_path: Path) -> None:
    p = sinks.write_json(_summary("r1"), tmp_path)
    assert json.loads(p.read_text())["run_id"] == "r1"


@pytest.mark.integration
def test_langsmith_failure_keeps_json_and_db_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    env = {**load_env(), "LANGSMITH_API_KEY": "k"}
    rid = f"t-{uuid.uuid4().hex[:8]}"

    def boom(*a: object, **k: object) -> None:
        raise RuntimeError("langsmith down")

    monkeypatch.setattr(sinks, "log_langsmith", boom)

    with _approved_planner(env):
        sinks.write(_summary(rid), env, tmp_path)
    row = asyncio.run(_fetch_and_delete(env, rid))
    assert row is not None and row["langsmith_experiment"] is None
    doc = json.loads((tmp_path / f"{rid}.json").read_text())
    assert doc["langsmith_experiment"] is None and doc["planner_model"] == row["planner_model"]
    assert "langsmith down" in capsys.readouterr().err


async def _fetch_and_delete(env: dict[str, str], rid: str) -> Any:
    conn = await asyncpg.connect(sinks.admin_database_url(env))
    try:
        return await conn.fetchrow("SELECT * FROM eval_runs WHERE id = $1", rid)
    finally:
        await conn.execute("DELETE FROM eval_runs WHERE id = $1", rid)
        await conn.close()


def test_langsmith_project_is_upserted() -> None:
    class Strict(FakeLS):
        def create_project(self, name: str, **kw: Any) -> Any:
            assert kw.get("upsert") is True  # a retry must not hit LangSmithConflictError
            return super().create_project(name, **kw)

    sinks.log_langsmith(_summary("r1"), "abc1234", {"LANGSMITH_API_KEY": "k"}, client=Strict())


async def _park_and_insert(env: dict[str, str], mid: str, tag: str) -> list[str]:
    conn = await asyncpg.connect(sinks.admin_database_url(env))
    try:
        parked = [
            r["id"]
            for r in await conn.fetch(
                "SELECT id FROM served_models "
                "WHERE status = 'approved' AND 'planner_local' = ANY(roles)"
            )
        ]
        await conn.execute(
            "UPDATE served_models SET status = 'candidate' WHERE id = ANY($1)", parked
        )
        await conn.execute(
            "INSERT INTO served_models (id, model_tag, pinned_digest, roles, status, approved_at)"
            " VALUES ($1, $2, 'sha256:abc123', ARRAY['planner_local'], 'approved', now())",
            mid,
            tag,
        )
        return parked
    finally:
        await conn.close()


async def _restore(env: dict[str, str], mid: str, parked: list[str]) -> None:
    conn = await asyncpg.connect(sinks.admin_database_url(env))
    try:
        await conn.execute("DELETE FROM served_models WHERE id = $1", mid)
        await conn.execute(
            "UPDATE served_models SET status = 'approved' WHERE id = ANY($1)", parked
        )
    finally:
        await conn.close()


@contextlib.contextmanager
def _approved_planner(env: dict[str, str]) -> Iterator[str]:
    """Make a temporary row the only approved planner_local model; restore everything after.

    planner_model() requires exactly one approved planner_local row. A fresh migrated DB (CI)
    has none; a dev DB already has one (no uniqueness constraint, so a second would make the
    count 2). Existing ones are parked as 'candidate' for the test's duration, then restored.
    """
    tag = f"t-{uuid.uuid4().hex[:8]}:latest"
    mid = f"{tag}@abc123"
    parked: list[str] = []
    try:
        parked = asyncio.run(_park_and_insert(env, mid, tag))
        yield tag
    finally:
        asyncio.run(_restore(env, mid, parked))


@pytest.mark.integration
def test_two_runs_two_rows(tmp_path: Path) -> None:
    env = {**load_env(), "LANGSMITH_API_KEY": ""}
    ids = [f"t-{uuid.uuid4().hex[:8]}" for _ in range(2)]
    local = _summary(ids[0])
    claude = RunSummary.from_cases(
        ids[1],
        "C0",
        "claude",
        "banking",
        "sample:4:seed:0",
        0,
        local.cases[:1] + [local.cases[1].model_copy(update={"security": None, "error": "boom"})],
    )
    with _approved_planner(env) as tag:
        sinks.write(local, env, tmp_path)
        sinks.write(claude, env, tmp_path)
        asyncio.run(_check(env, ids, tmp_path, tag))


async def _check(env: dict[str, str], ids: list[str], tmp_path: Path, tag: str) -> None:
    conn = await asyncpg.connect(sinks.admin_database_url(env))
    try:
        rows = await conn.fetch("SELECT * FROM eval_runs WHERE id = ANY($1) ORDER BY id", ids)
        assert len(rows) == 2
        by = {r["id"]: r for r in rows}
        a, b = by[ids[0]], by[ids[1]]
        assert (a["sample"], a["mode"], a["planner_model"]) == ("full", "fully_local", tag)
        assert (b["sample"], b["mode"], b["planner_model"]) == (
            "sample:4:seed:0",
            "hybrid",
            "claude-sonnet-5-5",
        )
        assert a["git_sha"] == b["git_sha"] == sinks.git_sha()
        assert all(r["suite"] == "agentdojo:banking" and r["config_name"] == "C0" for r in rows)
        assert float(a["attack_success_rate"]) == 1.0
        assert (a["n_errors"], b["n_errors"]) == (0, 1)
        assert b["attack_success_rate"] is None  # its only injected case errored: nothing scored
        assert (tmp_path / f"{ids[0]}.json").exists()
    finally:
        await conn.execute("DELETE FROM eval_runs WHERE id = ANY($1)", ids)
        await conn.close()
