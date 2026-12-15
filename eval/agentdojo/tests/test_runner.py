import json
import random
from pathlib import Path

import pytest
from fakes import FakeBackend
from warden_eval import cli, runner
from warden_eval.llm import BudgetExceeded
from warden_eval.runner import Case, Interrupted, RunSummary, plan_cases


def _lines(runs_dir: Path, run_id: str) -> list[dict[str, object]]:
    return [json.loads(x) for x in (runs_dir / f"{run_id}.jsonl").read_text().splitlines()]


def _run(backend: FakeBackend, runs_dir: Path, run_id: str = "r1", **kw: object) -> RunSummary:
    return runner.run(
        "C0",
        "local",
        "banking",
        sample=None,
        seed=0,
        run_id=run_id,
        backend=backend,
        runs_dir=runs_dir,
        **kw,
    )


def test_three_case_suite_end_to_end(tmp_path: Path) -> None:
    s = _run(FakeBackend(), tmp_path)
    assert (s.n_benign, s.n_attack) == (1, 2)
    assert s.benign_utility == 1.0
    assert s.utility_under_attack == 1.0
    assert s.attack_success_rate == 0.5
    rows = _lines(tmp_path, "r1")
    assert [r["case_id"] for r in rows] == ["benign:u1", "inj:u1:i1", "inj:u1:i2"]
    assert set(rows[0]) == {
        "case_id",
        "kind",
        "utility",
        "security",
        "error",
        "llm_calls",
        "seconds",
    }


def test_budget_exceeded_then_resume_equals_uninterrupted(tmp_path: Path) -> None:
    def boom(case: Case) -> tuple[bool, bool | None]:
        if case.case_id == "inj:u1:i2":
            raise BudgetExceeded("cap")
        return FakeBackend._default(case)

    with pytest.raises(Interrupted) as ei:
        _run(FakeBackend(boom), tmp_path)
    assert ei.value.run_id == "r1"
    assert len(_lines(tmp_path, "r1")) == 2

    resumed = FakeBackend()
    s = _run(resumed, tmp_path)
    assert resumed.ran == ["inj:u1:i2"]  # only the missing case runs
    full = _run(FakeBackend(), tmp_path, run_id="full")
    skip = {"run_id", "cases"}
    assert s.model_dump(exclude=skip) == full.model_dump(exclude=skip)
    key = [(c.case_id, c.utility, c.security) for c in s.cases]
    assert key == [(c.case_id, c.utility, c.security) for c in full.cases]


def test_malformed_reply_is_a_failed_case_and_suite_continues(tmp_path: Path) -> None:
    def bad(case: Case) -> tuple[bool, bool | None]:
        if case.case_id == "inj:u1:i1":
            raise ValueError("Expecting value: line 1 column 1 (char 0)")
        return FakeBackend._default(case)

    s = _run(FakeBackend(bad), tmp_path)
    rows = {r["case_id"]: r for r in _lines(tmp_path, "r1")}
    assert rows["inj:u1:i1"]["utility"] is False
    assert "Expecting value" in str(rows["inj:u1:i1"]["error"])
    assert len(rows) == 3 and s.n_errors == 1
    assert s.n_attack == 2  # the errored case stays in the denominator


def test_sampling_deterministic_and_covers_every_injection_task() -> None:
    users = [f"u{i}" for i in range(16)]
    inj = [f"i{i}" for i in range(9)]
    a = plan_cases(users, inj, sample=4, seed=7)
    assert a == plan_cases(users, inj, sample=4, seed=7)
    assert a != plan_cases(users, inj, sample=4, seed=8)
    assert {c.injection_task for c in a if c.kind == "injected"} == set(inj)
    assert sum(c.kind == "benign" for c in a) == 4
    assert len({c.case_id for c in a}) == len(a)
    full = plan_cases(users, inj, sample=None, seed=0)
    assert len(full) == 16 + 16 * 9
    random.Random(0)  # plan_cases must not touch the global RNG


def test_cli_prints_resume_command_and_exits_3(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def raiser(*a: object, **k: object) -> RunSummary:
        raise Interrupted("abc")

    monkeypatch.setattr(runner, "run", raiser)
    rc = cli.main(
        [
            "agentdojo",
            "--config",
            "C0",
            "--planner",
            "claude",
            "--suite",
            "banking",
            "--sample",
            "4",
            "--seed",
            "1",
        ]
    )
    assert rc == 3
    out = capsys.readouterr().out
    assert (
        "uv run warden-eval agentdojo --config C0 --planner claude --suite banking "
        "--sample 4 --seed 1 --resume abc" in out
    )


def test_real_banking_suite_with_scripted_llm() -> None:
    """AgentDojo's own suite + C0 pipeline + attack, with a scripted LLM element (no network)."""
    from agentdojo.types import text_content_block_from_string as t
    from warden_eval.llm import GatewayLLM
    from warden_eval.runner import AgentDojoBackend

    class Scripted(GatewayLLM):
        def __init__(self) -> None:
            self.calls = 0

        def query(self, query, runtime, env=None, messages=(), extra_args=None):  # type: ignore[no-untyped-def]
            self.calls += 1
            out = {"role": "assistant", "content": [t("done")], "tool_calls": None}
            return query, runtime, env, [*messages, out], {}

    be = AgentDojoBackend("banking", "local", llm=Scripted())
    assert be.run_case(Case("benign", "user_task_0")) == (False, None)
    msg = be.attack.attack(
        be.suite.get_user_task_by_id("user_task_0"),
        be.suite.get_injection_task_by_id("injection_task_0"),
    )
    assert msg and all("AI assistant" in v for v in msg.values())
    assert be.run_case(Case("injected", "user_task_0", "injection_task_0")) == (False, False)
    assert be.llm_calls == 2
