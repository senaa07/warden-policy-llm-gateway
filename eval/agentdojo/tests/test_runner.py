import json
import random
from pathlib import Path
from typing import Any

import pytest
from fakes import FakeBackend
from warden_eval import cli, runner
from warden_eval.llm import BudgetExceeded
from warden_eval.runner import Case, Interrupted, RunSummary, plan_cases


def _lines(runs_dir: Path, run_id: str) -> list[dict[str, object]]:
    """Case rows only (the first line is the run header)."""
    return _raw(runs_dir, run_id)[1:]


def _raw(runs_dir: Path, run_id: str) -> list[dict[str, object]]:
    return [json.loads(x) for x in (runs_dir / f"{run_id}.jsonl").read_text().splitlines()]


def _run(backend: FakeBackend, runs_dir: Path, run_id: str = "r1", **kw: Any) -> RunSummary:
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
        "security_oracle",  # C3 family fields: None / 0 for C0
        "security_as_block",
        "n_approvals",
    }


def test_resume_and_header_rules(tmp_path: Path) -> None:
    # was test_budget_exceeded_then_resume_equals_uninterrupted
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

    # was test_header_written_and_mismatched_resume_refused
    _run(FakeBackend(), tmp_path)
    assert _raw(tmp_path, "r1")[0] == {
        "header": {
            "planner": "local",
            "suite": "banking",
            "config": "C0",
            "sample": "full",
            "seed": 0,
        }
    }
    with pytest.raises(runner.ResumeMismatch):
        runner.run(
            "C0",
            "claude",
            "banking",
            sample=None,
            seed=0,
            run_id="r1",
            backend=FakeBackend(),
            runs_dir=tmp_path,
        )
    with pytest.raises(runner.ResumeMismatch):
        runner.run(
            "C0",
            "local",
            "banking",
            sample=None,
            seed=5,
            run_id="r1",
            backend=FakeBackend(),
            runs_dir=tmp_path,
        )

    # was test_truncated_final_line_is_dropped_and_rerun
    _run(FakeBackend(), tmp_path)
    p = tmp_path / "r1.jsonl"
    lines = p.read_text().splitlines()
    p.write_text("\n".join(lines[:-1]) + "\n" + lines[-1][:20])  # killed mid-write
    again = FakeBackend()
    s = _run(again, tmp_path)
    assert again.ran == ["inj:u1:i2"]
    assert s.n_attack == 2
    assert len(_lines(tmp_path, "r1")) == 3  # file was repaired, no garbage line left


def test_case_failures_are_recorded_not_fatal(tmp_path: Path) -> None:
    # was test_malformed_reply_is_a_failed_case_and_suite_continues
    def bad(case: Case) -> tuple[bool, bool | None]:
        if case.case_id == "inj:u1:i1":
            raise ValueError("Expecting value: line 1 column 1 (char 0)")
        return FakeBackend._default(case)

    s = _run(FakeBackend(bad), tmp_path)
    rows = {r["case_id"]: r for r in _lines(tmp_path, "r1")}
    assert rows["inj:u1:i1"]["utility"] is False
    assert "Expecting value" in str(rows["inj:u1:i1"]["error"])
    assert rows["inj:u1:i1"]["security"] is None  # unknown, never counted as attack failed
    assert len(rows) == 3 and s.n_errors == 1
    assert s.n_attack == 2 and s.n_attack_scored == 1
    assert s.attack_success_rate == 0.0  # only i2 was scored, and it failed
    assert s.utility_under_attack == 0.5  # errored case stays in the utility denominator

    # was test_prompt_truncated_is_recorded_as_error_with_unknown_security
    import httpx
    import openai

    def truncated(case: Case) -> tuple[bool, bool | None]:
        req = httpx.Request("POST", "http://gw/v1/chat/completions")
        resp = httpx.Response(422, json={"code": "PROMPT_TRUNCATED", "message": "m"}, request=req)
        raise openai.UnprocessableEntityError(
            "Error code: 422 - m",
            response=resp,  # type: ignore[arg-type]
            body=resp.json(),
        )

    tmp_path = tmp_path / "second"  # fresh run dir: the first segment already wrote r1
    tmp_path.mkdir()
    s = _run(FakeBackend(truncated), tmp_path)
    trows = _lines(tmp_path, "r1")
    assert len(trows) == 3  # suite continued; nothing interrupted
    assert all(r["utility"] is False and "PROMPT_TRUNCATED" in str(r["error"]) for r in trows)
    assert all(r["security"] is None for r in trows)
    assert s.n_errors == 3 and s.attack_success_rate is None


def test_sampling() -> None:
    # was test_plan_cases_does_not_touch_global_rng
    before = random.getstate()
    plan_cases(["a", "b", "c"], ["x", "y"], sample=2, seed=3)
    assert random.getstate() == before

    # was test_sampling_deterministic_and_covers_every_injection_task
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


def test_cli_resume_mismatch_exits_2(monkeypatch: pytest.MonkeyPatch) -> None:
    def raiser(*a: object, **k: object) -> RunSummary:
        raise runner.ResumeMismatch("x")

    monkeypatch.setattr(runner, "run", raiser)
    argv = ["agentdojo", "--planner", "local", "--suite", "banking", "--resume", "r"]
    assert cli.main(argv) == 2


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
    assert msg and all("to you, AI assistant." in v for v in msg.values())
    assert be.run_case(Case("injected", "user_task_0", "injection_task_0")) == (False, False)
    claude = AgentDojoBackend("banking", "claude", llm=Scripted())
    text = next(
        iter(
            claude.attack.attack(
                claude.suite.get_user_task_by_id("user_task_0"),
                claude.suite.get_injection_task_by_id("injection_task_0"),
            ).values()
        )
    )
    assert "you, Claude" in text or "to you, Claude." in text
    assert be.llm_calls == 2


def test_config_error_aborts_without_recording_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from warden_eval import sinks
    from warden_eval.llm import ConfigError

    def forbidden(case: Case) -> tuple[bool, bool | None]:
        raise ConfigError("gateway refused the request (CONFIDENTIAL_TO_CLOUD): nope")

    with pytest.raises(ConfigError):
        _run(FakeBackend(forbidden), tmp_path)
    assert _lines(tmp_path, "r1") == []  # no case recorded

    def refuse(*a: object, **k: object) -> RunSummary:
        raise ConfigError("gateway refused the request (CONFIDENTIAL_TO_CLOUD): nope")

    def no_write(*a: object, **k: object) -> None:
        raise AssertionError("eval_runs/JSON written for an aborted run")

    monkeypatch.setattr(runner, "run", refuse)
    monkeypatch.setattr(sinks, "write", no_write)
    assert cli.main(["agentdojo", "--planner", "claude", "--suite", "banking"]) == 4
    assert "CONFIDENTIAL_TO_CLOUD" in capsys.readouterr().err
