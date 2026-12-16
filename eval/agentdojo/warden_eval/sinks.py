"""Result sinks: eval_runs row, JSON summary, LangSmith (only when LANGSMITH_API_KEY is set)."""

import asyncio
import json
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

import asyncpg
import langsmith

from warden_eval.env import REPO, load_env
from warden_eval.runner import RunSummary

RESULTS_DIR = REPO / "eval" / "agentdojo" / "results"
CLAUDE_MODEL = "claude-sonnet-5-5"


def git_sha() -> str:
    return subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"],
        cwd=REPO,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def admin_database_url(env: dict[str, str]) -> str:
    if env.get("WARDEN_ADMIN_DATABASE_URL"):
        return env["WARDEN_ADMIN_DATABASE_URL"]
    pw = env.get("POSTGRES_PASSWORD", "warden-dev-only")
    return f"postgres://warden:{pw}@127.0.0.1:5432/warden?sslmode=disable"


async def planner_model(planner: str, conn: asyncpg.Connection) -> str:
    """The real model behind the route."""
    if planner == "claude":
        return CLAUDE_MODEL
    tags = await conn.fetch(
        "SELECT model_tag FROM served_models "
        "WHERE status = 'approved' AND 'planner_local' = ANY(roles) ORDER BY approved_at DESC"
    )
    if len(tags) != 1:
        raise RuntimeError(f"expected exactly one approved planner_local model, found {len(tags)}")
    return str(tags[0]["model_tag"])


async def insert_eval_run(
    conn: asyncpg.Connection,
    s: RunSummary,
    sha: str,
    model: str,
    experiment: str | None,
) -> None:
    await conn.execute(
        "INSERT INTO eval_runs (id, suite, config_name, planner_model, git_sha, benign_utility, "
        "utility_under_attack, attack_success_rate, sample, cost_usd, mode, langsmith_experiment, "
        "n_errors, asr_oracle_approver, asr_approve_all, asr_approval_as_block, approval_rate) "
        "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,0,$10,$11,$12,$13,$14,$15,$16)",
        s.run_id,
        f"agentdojo:{s.suite}",
        s.config,
        model,
        sha,
        s.benign_utility,
        s.utility_under_attack,
        s.attack_success_rate,
        s.sample,
        "hybrid" if s.planner == "claude" else "fully_local",
        experiment,
        s.n_errors,
        s.asr_oracle_approver,
        s.asr_approve_all,
        s.asr_approval_as_block,
        s.approval_rate,
    )


def write_json(
    s: RunSummary, results_dir: Path = RESULTS_DIR, provenance: dict[str, str | None] | None = None
) -> Path:
    results_dir.mkdir(parents=True, exist_ok=True)
    path = results_dir / f"{s.run_id}.json"
    doc = {**s.model_dump(), **(provenance or {})}
    path.write_text(json.dumps(doc, indent=2) + "\n")
    return path


def log_langsmith(
    s: RunSummary, sha: str, env: dict[str, str], client: Any | None = None
) -> str | None:
    """One project per run, one run per case, feedback `utility` and `security`."""
    key = env.get("LANGSMITH_API_KEY", "")
    if not key:
        return None
    ls = client if client is not None else langsmith.Client(api_key=key)
    project = f"warden-agentdojo-{s.suite}-{s.config}-{s.planner}-{sha}-{s.run_id}"
    session_id = ls.create_project(project, upsert=True).id
    for c in s.cases:
        rid = uuid.uuid4()
        ls.create_run(
            id=rid,
            name=c.case_id,
            run_type="chain",
            project_name=project,
            inputs={"case_id": c.case_id, "kind": c.kind},
            outputs={"utility": c.utility, "security": c.security, "llm_calls": c.llm_calls},
            error=c.error,
        )
        ls.create_feedback(run_id=rid, key="utility", score=float(c.utility), session_id=session_id)
        if c.security is not None:
            ls.create_feedback(
                run_id=rid, key="security", score=float(c.security), session_id=session_id
            )
    ls.flush()
    return project


async def _write_db(s: RunSummary, sha: str, env: dict[str, str]) -> str:
    conn = await asyncpg.connect(admin_database_url(env))
    try:
        model = await planner_model(s.planner, conn)
        await insert_eval_run(conn, s, sha, model, None)
        return model
    finally:
        await conn.close()


async def _set_experiment(s: RunSummary, env: dict[str, str], experiment: str) -> None:
    conn = await asyncpg.connect(admin_database_url(env))
    try:
        await conn.execute(
            "UPDATE eval_runs SET langsmith_experiment = $1 WHERE id = $2", experiment, s.run_id
        )
    finally:
        await conn.close()


def write(
    s: RunSummary, env: dict[str, str] | None = None, results_dir: Path = RESULTS_DIR
) -> Path:
    """JSON first, then eval_runs, then LangSmith: the authoritative sinks never wait on LangSmith.

    A LangSmith failure is reported and leaves langsmith_experiment NULL; JSON and DB stay written.
    """
    env = env if env is not None else load_env()
    sha = git_sha()
    if s.dev_runtime:
        # runc dev run: a marked JSON file in a gitignored subfolder; no eval_runs row, no LangSmith
        return write_json(s, results_dir / "dev", {"git_sha": sha})
    write_json(s, results_dir, {"git_sha": sha})
    model = asyncio.run(_write_db(s, sha, env))
    experiment: str | None = None
    try:
        experiment = log_langsmith(s, sha, env)
        if experiment:
            asyncio.run(_set_experiment(s, env, experiment))
    except Exception as e:  # noqa: BLE001 - reported below; JSON and DB are already written
        print(
            f"WARNING: LangSmith logging failed ({type(e).__name__}: {e}); "
            "langsmith_experiment left NULL",
            file=sys.stderr,
        )
        experiment = None
    return write_json(
        s, results_dir, {"git_sha": sha, "planner_model": model, "langsmith_experiment": experiment}
    )
