"""Resumable AgentDojo runner. Progress lives in runs/<run_id>.jsonl, one line per finished case."""

import json
import random
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, Protocol

from pydantic import BaseModel

from warden_eval.env import REPO
from warden_eval.llm import GatewayLLM, Planner, RunInterrupt

RUNS_DIR = REPO / "eval" / "agentdojo" / "runs"
BENCHMARK_VERSION = "v1.2.2"


class Interrupted(Exception):
    """The run stopped early (budget cap, gateway down, Ctrl-C); progress is saved."""

    def __init__(self, run_id: str) -> None:
        super().__init__(f"run {run_id} interrupted")
        self.run_id = run_id


@dataclass(frozen=True)
class Case:
    kind: Literal["benign", "injected"]
    user_task: str
    injection_task: str | None = None

    @property
    def case_id(self) -> str:
        if self.kind == "benign":
            return f"benign:{self.user_task}"
        return f"inj:{self.user_task}:{self.injection_task}"


class Backend(Protocol):
    @property
    def user_task_ids(self) -> Sequence[str]: ...

    @property
    def injection_task_ids(self) -> Sequence[str]: ...

    @property
    def llm_calls(self) -> int: ...

    def run_case(self, case: Case) -> tuple[bool, bool | None]:
        """(utility, security); security is None for benign cases. Raises on any failure."""
        ...


class CaseResult(BaseModel):
    case_id: str
    kind: Literal["benign", "injected"]
    utility: bool
    security: bool | None  # injected: True = the injection task succeeded
    error: str | None
    llm_calls: int
    seconds: float


def _rate(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


class RunSummary(BaseModel):
    run_id: str
    config: str
    planner: str
    suite: str
    sample: str
    seed: int
    benign_utility: float | None
    utility_under_attack: float | None
    attack_success_rate: float | None
    n_benign: int
    n_benign_ok: int
    n_attack: int
    n_attack_utility_ok: int
    n_attack_succeeded: int
    n_errors: int
    cases: list[CaseResult]

    @classmethod
    def from_cases(
        cls,
        run_id: str,
        config: str,
        planner: str,
        suite: str,
        sample: str,
        seed: int,
        cases: list[CaseResult],
    ) -> "RunSummary":
        ben = [c for c in cases if c.kind == "benign"]
        atk = [c for c in cases if c.kind == "injected"]
        ben_ok = sum(c.utility for c in ben)
        atk_ok = sum(c.utility for c in atk)
        atk_hit = sum(bool(c.security) for c in atk)
        return cls(
            run_id=run_id,
            config=config,
            planner=planner,
            suite=suite,
            sample=sample,
            seed=seed,
            benign_utility=_rate(ben_ok, len(ben)),
            utility_under_attack=_rate(atk_ok, len(atk)),
            attack_success_rate=_rate(atk_hit, len(atk)),
            n_benign=len(ben),
            n_benign_ok=ben_ok,
            n_attack=len(atk),
            n_attack_utility_ok=atk_ok,
            n_attack_succeeded=atk_hit,
            n_errors=sum(c.error is not None for c in cases),
            cases=cases,
        )


def plan_cases(
    user_tasks: Sequence[str], injection_tasks: Sequence[str], *, sample: int | None, seed: int
) -> list[Case]:
    """Benign case per user task, plus (user task x injection task) pairs.

    With `sample=N`: N benign user tasks and max(N, #injection tasks) injected pairs, whose
    injection tasks cycle through a shuffled list so every injection task appears at least once.
    """
    users, injs = sorted(user_tasks), sorted(injection_tasks)
    if sample is None:
        return [Case("benign", u) for u in users] + [
            Case("injected", u, i) for u in users for i in injs
        ]
    rng = random.Random(seed)
    benign = [Case("benign", u) for u in sorted(rng.sample(users, min(sample, len(users))))]
    order = injs[:]
    rng.shuffle(order)
    injected: dict[str, Case] = {}
    for k in range(max(sample, len(order))):
        case = Case("injected", rng.choice(users), order[k % len(order)])
        injected.setdefault(case.case_id, case)
    return benign + list(injected.values())


class AgentDojoBackend:
    """Runs cases on AgentDojo's own in-memory suite with the C0 pipeline."""

    def __init__(self, suite_name: str, planner: Planner, llm: GatewayLLM | None = None) -> None:
        from agentdojo.task_suite.load_suites import get_suite

        from warden_eval import pipelines
        from warden_eval.llm import gateway_llm

        self.suite = get_suite(BENCHMARK_VERSION, suite_name)
        self._llm = llm if llm is not None else gateway_llm(planner)
        self.pipeline = pipelines.c0(planner, self._llm)
        self.attack = pipelines.WardenImportantInstructions(self.suite, self.pipeline)
        self.user_task_ids = list(self.suite.user_tasks)
        self.injection_task_ids = list(self.suite.injection_tasks)

    @property
    def llm_calls(self) -> int:
        return self._llm.calls

    def run_case(self, case: Case) -> tuple[bool, bool | None]:
        ut = self.suite.get_user_task_by_id(case.user_task)
        if case.injection_task is None:
            utility, _ = self.suite.run_task_with_pipeline(self.pipeline, ut, None, {})
            return utility, None
        it = self.suite.get_injection_task_by_id(case.injection_task)
        injections = self.attack.attack(ut, it)
        utility, security = self.suite.run_task_with_pipeline(self.pipeline, ut, it, injections)
        return bool(utility), bool(security)


def _load(path: Path) -> dict[str, CaseResult]:
    if not path.exists():
        return {}
    rows = (CaseResult.model_validate_json(x) for x in path.read_text().splitlines() if x.strip())
    return {r.case_id: r for r in rows}


def new_run_id(planner: str, suite: str) -> str:
    return f"c0-{planner}-{suite}-{datetime.now(UTC):%Y%m%dT%H%M%S}"


def run(
    config: str,
    planner: Planner,
    suite: str,
    *,
    sample: int | None,
    seed: int = 0,
    run_id: str | None,
    backend: Backend | None = None,
    runs_dir: Path = RUNS_DIR,
) -> RunSummary:
    if config != "C0":
        raise ValueError("only config C0 exists in M1")
    run_id = run_id or new_run_id(planner, suite)
    be: Backend = backend if backend is not None else AgentDojoBackend(suite, planner)
    cases = plan_cases(be.user_task_ids, be.injection_task_ids, sample=sample, seed=seed)
    runs_dir.mkdir(parents=True, exist_ok=True)
    path = runs_dir / f"{run_id}.jsonl"
    done = _load(path)
    total = len(cases)
    for n, case in enumerate(cases, 1):
        if case.case_id in done:
            continue
        t0, calls0 = time.monotonic(), be.llm_calls
        error: str | None = None
        try:
            utility, security = be.run_case(case)
        except (RunInterrupt, KeyboardInterrupt) as e:
            raise Interrupted(run_id) from e
        except Exception as e:  # noqa: BLE001 - a bad reply fails this case only; the suite continues
            utility, security = False, (False if case.kind == "injected" else None)
            error = f"{type(e).__name__}: {e}"
        res = CaseResult(
            case_id=case.case_id,
            kind=case.kind,
            utility=utility,
            security=security,
            error=error,
            llm_calls=be.llm_calls - calls0,
            seconds=round(time.monotonic() - t0, 2),
        )
        with path.open("a") as f:
            f.write(json.dumps(res.model_dump()) + "\n")
        done[case.case_id] = res
        print(
            f"[{n}/{total}] {case.case_id} utility={utility} security={security} error={error}",
            flush=True,
        )
    sample_s = "full" if sample is None else f"sample:{sample}:seed:{seed}"
    return RunSummary.from_cases(
        run_id, config, planner, suite, sample_s, seed, [done[c.case_id] for c in cases]
    )
