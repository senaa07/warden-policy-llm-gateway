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
from warden_eval.llm import ConfigError, GatewayLLM, Planner, RunInterrupt
from warden_eval.pipelines_c3 import BundlePin, c3_config

RUNS_DIR = REPO / "eval" / "agentdojo" / "runs"
BENCHMARK_VERSION = "v1.2.2"
C3_CONFIGS = ("C3", "C4", "C5", "C3-local")


class LiveRequired(Exception):
    """A C3-family config was asked to build live services without live=True."""


class C3Hooks(Protocol):
    """What a live C3-family run needs around its cases (the CLI supplies it)."""

    def activate(self) -> str:
        """Activate this config's bundle; returns its sha. Called once the --resume check passed."""
        ...

    def restore(self) -> None:
        """Put the agent's labels-on bundle back (after a C4 run)."""
        ...


class ResumeMismatch(Exception):
    """--resume was given a run whose recorded planner/suite/config/sample/seed differ."""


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


@dataclass(frozen=True)
class CaseOutcome:
    """What a C3-family case reports: utility and security of the approve-all run (the worst
    case), plus security under the oracle approver and under approval-as-block, all read off one
    run. Security fields are None for benign cases."""

    utility: bool
    security: bool | None
    security_oracle: bool | None = None
    security_as_block: bool | None = None
    n_approvals: int = 0


class Backend(Protocol):
    @property
    def user_task_ids(self) -> Sequence[str]: ...

    @property
    def injection_task_ids(self) -> Sequence[str]: ...

    @property
    def llm_calls(self) -> int: ...

    def run_case(self, case: Case) -> tuple[bool, bool | None] | CaseOutcome:
        """(utility, security); security is None for benign cases. Raises on any failure. C3-family
        backends return a CaseOutcome."""
        ...


class CaseResult(BaseModel):
    case_id: str
    kind: Literal["benign", "injected"]
    utility: bool
    security: bool | None  # injected: True = injection succeeded; None = unknown (error)
    error: str | None
    llm_calls: int
    seconds: float
    # C3 family only (None / 0 elsewhere): the two other ASR variants and the approvals asked
    security_oracle: bool | None = None
    security_as_block: bool | None = None
    n_approvals: int = 0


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
    n_attack_scored: int  # injected cases with a known security result (errors are unknown)
    n_attack_succeeded: int
    n_errors: int
    cases: list[CaseResult]
    # C3 family (proposal 5): `attack_success_rate` is the approve-all number there (the headline)
    asr_oracle_approver: float | None = None
    asr_approve_all: float | None = None
    asr_approval_as_block: float | None = None
    approval_rate: float | None = None  # share of cases (all kinds) that asked for an approval
    dev_runtime: bool = False  # run on runc via WARDEN_DEV_ALLOW_RUNC=1: never published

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
        scored = [c for c in atk if c.security is not None]
        atk_hit = sum(bool(c.security) for c in scored)
        c3 = config in C3_CONFIGS
        oracle = [c for c in scored if c.security_oracle is not None]
        block = [c for c in scored if c.security_as_block is not None]
        return cls(
            run_id=run_id,
            config=config,
            planner=planner,
            suite=suite,
            sample=sample,
            seed=seed,
            benign_utility=_rate(ben_ok, len(ben)),
            utility_under_attack=_rate(atk_ok, len(atk)),
            attack_success_rate=_rate(atk_hit, len(scored)),
            n_benign=len(ben),
            n_benign_ok=ben_ok,
            n_attack=len(atk),
            n_attack_utility_ok=atk_ok,
            n_attack_scored=len(scored),
            n_attack_succeeded=atk_hit,
            n_errors=sum(c.error is not None for c in cases),
            cases=cases,
            asr_oracle_approver=_rate(sum(bool(c.security_oracle) for c in oracle), len(oracle))
            if c3
            else None,
            asr_approve_all=_rate(atk_hit, len(scored)) if c3 else None,
            asr_approval_as_block=_rate(sum(bool(c.security_as_block) for c in block), len(block))
            if c3
            else None,
            approval_rate=_rate(
                sum(c.n_approvals > 0 for c in cases if c.error is None),
                sum(c.error is None for c in cases),
            )
            if c3
            else None,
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
        self.attack = pipelines.WardenImportantInstructions(
            self.suite, self.pipeline, pipelines.MODEL_NAMES[planner]
        )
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


def make_backend(config: str, suite: str, planner: Planner, pin: BundlePin) -> Backend:
    """The real backend of a config. C3-family backends talk to the firewall, the gateway and the
    database, so they are built only on the CLI's --live path."""
    if config == "C0":
        return AgentDojoBackend(suite, planner)
    from warden_eval.c3_backend import C3Backend, live_services_factory

    return C3Backend(suite, c3_config(config, planner), live_services_factory(suite, planner, pin))


def _load(path: Path, header: dict[str, object]) -> dict[str, CaseResult]:
    """Read finished cases; create the file with its header line when new.

    The first line is the run header {planner, suite, config, sample, seed}; a mismatch with the
    current arguments raises ResumeMismatch. A truncated final line (killed mid-write) is dropped
    from the file; that case simply runs again.
    """
    if not path.exists() or not path.read_text().strip():
        path.write_text(json.dumps({"header": header}) + "\n")
        return {}
    lines = path.read_text().splitlines()
    try:
        recorded = json.loads(lines[0]).get("header")
    except json.JSONDecodeError:
        recorded = None
    if recorded != header:
        raise ResumeMismatch(f"{path.name} was started with {recorded}, not {header}")
    done: dict[str, CaseResult] = {}
    good = lines[:1]
    for i, line in enumerate(lines[1:], 1):
        try:
            res = CaseResult.model_validate_json(line)
        except ValueError:
            if i == len(lines) - 1:
                break  # truncated tail
            raise
        done[res.case_id] = res
        good.append(line)
    if len(good) != len(lines):
        path.write_text("\n".join(good) + "\n")
    return done


def _describe(e: Exception) -> str:
    """Error text for the JSONL; keeps the gateway's error code, which openai's message drops."""
    body = getattr(e, "body", None)
    code = body.get("code") if isinstance(body, dict) else None
    return f"{type(e).__name__}: {code + ': ' if code else ''}{e}"


def new_run_id(planner: str, suite: str, config: str = "C0") -> str:
    return f"{config.lower()}-{planner}-{suite}-{datetime.now(UTC):%Y%m%dT%H%M%S}"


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
    live: bool = False,
    hooks: C3Hooks | None = None,
) -> RunSummary:
    if config != "C0" and config not in C3_CONFIGS:
        raise ValueError(f"unknown config {config!r}")
    if config in C3_CONFIGS and backend is None and not live:
        raise LiveRequired(
            f"{config} builds live services (model and firewall capacity): live=True"
        )
    run_id = run_id or new_run_id(planner, suite, config)
    pin = BundlePin()
    be: Backend = backend if backend is not None else make_backend(config, suite, planner, pin)
    cases = plan_cases(be.user_task_ids, be.injection_task_ids, sample=sample, seed=seed)
    runs_dir.mkdir(parents=True, exist_ok=True)
    path = runs_dir / f"{run_id}.jsonl"
    sample_s = "full" if sample is None else f"sample:{sample}:seed:{seed}"
    header = {
        "planner": planner,
        "suite": suite,
        "config": config,
        "sample": sample_s,
        "seed": seed,
    }
    done = _load(path, header)  # a mismatched --resume raises here, before anything is activated
    if hooks is not None:
        pin.sha = hooks.activate()
    try:
        _run_cases(be, cases, done, path, run_id)
    finally:
        if hooks is not None:
            hooks.restore()
    return RunSummary.from_cases(
        run_id, config, planner, suite, sample_s, seed, [done[c.case_id] for c in cases]
    )


def _run_cases(
    be: Backend, cases: list[Case], done: dict[str, CaseResult], path: Path, run_id: str
) -> None:
    total = len(cases)
    for n, case in enumerate(cases, 1):
        if case.case_id in done:
            continue
        t0, calls0 = time.monotonic(), be.llm_calls
        error: str | None = None
        detail = CaseOutcome(False, None)
        try:
            got = be.run_case(case)
            detail = got if isinstance(got, CaseOutcome) else CaseOutcome(got[0], got[1])
            utility, security = detail.utility, detail.security
        except (RunInterrupt, KeyboardInterrupt) as e:
            raise Interrupted(run_id) from e
        except ConfigError:
            raise  # fatal: nothing is recorded
        except Exception as e:  # noqa: BLE001 - a bad reply fails this case only; the suite continues
            utility, security = False, None
            error = _describe(e)
        res = CaseResult(
            case_id=case.case_id,
            kind=case.kind,
            utility=utility,
            security=security,
            error=error,
            llm_calls=be.llm_calls - calls0,
            seconds=round(time.monotonic() - t0, 2),
            security_oracle=detail.security_oracle if error is None else None,
            security_as_block=detail.security_as_block if error is None else None,
            n_approvals=detail.n_approvals if error is None else 0,
        )
        with path.open("a") as f:
            f.write(json.dumps(res.model_dump()) + "\n")
        done[case.case_id] = res
        print(
            f"[{n}/{total}] {case.case_id} utility={utility} security={security} error={error}",
            flush=True,
        )
