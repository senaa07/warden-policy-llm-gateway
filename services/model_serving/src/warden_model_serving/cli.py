"""`warden-models`: host-side admin CLI for the approved-model registry."""

import argparse
import asyncio
import dataclasses
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Awaitable, Callable
from decimal import Decimal
from pathlib import Path
from typing import Any, Protocol, TypeVar

import asyncpg
import httpx

from warden_model_serving.bench.common import SuiteResult
from warden_model_serving.bench.run import (
    SUITES_BY_ROLE,
    classifier_bar,
    extractor_bar,
    public_guard,
    run_for_roles,
    topic_bar,
)
from warden_model_serving.registry import LOCAL_MODEL_ROLES
from warden_model_serving.tags import normalize_tag, registry_id

GIB = 1024**3
MIN_FREE_BYTES = 2 * GIB
ROLES = ("planner_local", "extractor", "embedder", "judge", "classifier", "topic")
EMBEDDING_DIM = 768
T = TypeVar("T")


def read_env(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    pairs = (ln.split("=", 1) for ln in path.read_text().splitlines() if "=" in ln)
    return {k.strip(): v.strip() for k, v in pairs if not k.startswith("#")}


def _repo_root() -> Path:
    for p in (Path.cwd(), *Path.cwd().parents, *Path(__file__).resolve().parents):
        if (p / "env.example").exists():
            return p
    return Path.cwd()


def load_env() -> dict[str, str]:
    root = _repo_root()
    # Same layering as scripts/bootstrap_gateway.py: env.example, then .env, then process env.
    return {**read_env(root / "env.example"), **read_env(root / ".env"), **os.environ}


def admin_database_url(env: dict[str, str]) -> str:
    if env.get("WARDEN_ADMIN_DATABASE_URL"):
        return env["WARDEN_ADMIN_DATABASE_URL"]
    pw = env.get("POSTGRES_PASSWORD", "warden-dev-only")
    return f"postgres://warden:{pw}@127.0.0.1:5432/warden?sslmode=disable"


class Refusal(Exception):
    """Usage error or policy refusal: exit 2."""


class Db(Protocol):
    def upsert_candidate(self, row: dict[str, Any]) -> str: ...
    def rows_for_tag(self, tag: str) -> list[dict[str, Any]]: ...
    def latest_suite_passes(self, model_id: str, role: str) -> dict[str, bool]: ...
    def role_holders(self, tag: str, roles: list[str]) -> list[dict[str, Any]]: ...
    def approve(
        self, model_id: str, tag: str, by: str, roles: list[str], replace: bool = False
    ) -> None: ...
    def add_role(self, model_id: str, role: str, replace: bool = False) -> None: ...
    def quarantine(self, tag: str, reason: str) -> list[str]: ...
    def list_rows(self) -> list[dict[str, Any]]: ...
    def insert_benchmarks(
        self, model_id: str, results: list[SuiteResult], hardware: str, git_sha: str
    ) -> None: ...


def _num(v: float | None) -> Decimal | None:
    return None if v is None else Decimal(str(round(v, 4)))


async def _suite_passes(c: asyncpg.Connection, model_id: str, role: str) -> dict[str, bool]:
    """Latest `passed_thresholds` per suite for (model, role)."""
    rows = await c.fetch(
        "SELECT DISTINCT ON (suite) suite, passed_thresholds FROM model_benchmarks"
        " WHERE served_model_id = $1 AND role = $2 ORDER BY suite, id DESC",
        model_id,
        role,
    )
    return {r["suite"]: bool(r["passed_thresholds"]) for r in rows}


def gate_failure(role: str, passes: dict[str, bool]) -> str | None:
    """Why `role` may not be approved, or None: every suite of the role must pass (latest row)."""
    for suite in SUITES_BY_ROLE[role]:
        if suite not in passes:
            return f"no benchmark for role {role} suite {suite}"
        if not passes[suite]:
            return f"role {role} suite {suite} did not pass thresholds"
    return None


class PgDb:
    """One short-lived connection per call; the CLI is not latency sensitive."""

    def __init__(self, url: str) -> None:
        self._url = url

    def _run(self, fn: Callable[[asyncpg.Connection], Awaitable[T]]) -> T:
        async def go() -> T:
            conn = await asyncpg.connect(self._url, timeout=5)
            try:
                return await fn(conn)
            finally:
                await conn.close()

        return asyncio.run(go())

    def upsert_candidate(self, row: dict[str, Any]) -> str:
        async def fn(c: asyncpg.Connection) -> str:
            async with c.transaction():
                old = await c.fetchrow(
                    "SELECT id, roles, max_concurrency, keep_alive, status::text AS status"
                    " FROM served_models WHERE model_tag = $1 AND pinned_digest = $2 FOR UPDATE",
                    row["model_tag"], row["pinned_digest"],
                )  # fmt: skip
                if old is None:
                    await c.execute(
                        "INSERT INTO served_models (id, model_tag, pinned_digest, roles,"
                        " context_tokens, quantization, embedding_dim, max_concurrency,"
                        " keep_alive, status) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'candidate')",
                        row["id"], row["model_tag"], row["pinned_digest"], row["roles"],
                        row["context_tokens"], row["quantization"], row["embedding_dim"],
                        row["max_concurrency"], row["keep_alive"],
                    )  # fmt: skip
                    return "created"
                same = (
                    sorted(old["roles"]) == sorted(row["roles"])
                    and old["max_concurrency"] == row["max_concurrency"]
                    and old["keep_alive"] == row["keep_alive"]
                )
                if same:
                    return "unchanged"
                # FR-26: a changed role set / limits must be re-approved against benchmarks.
                await c.execute(
                    "UPDATE served_models SET roles = $2, max_concurrency = $3, keep_alive = $4,"
                    " embedding_dim = $5, status = 'candidate', approved_by = NULL,"
                    " approved_at = NULL WHERE id = $1",
                    old["id"], row["roles"], row["max_concurrency"], row["keep_alive"],
                    row["embedding_dim"],
                )  # fmt: skip
                return "reset" if old["status"] != "candidate" else "updated"

        return self._run(fn)

    def rows_for_tag(self, tag: str) -> list[dict[str, Any]]:
        async def fn(c: asyncpg.Connection) -> list[dict[str, Any]]:
            rs = await c.fetch(
                "SELECT id, model_tag, pinned_digest, roles, embedding_dim, status::text AS status"
                " FROM served_models WHERE model_tag = $1",
                tag,
            )
            return [dict(r) for r in rs]

        return self._run(fn)

    def latest_suite_passes(self, model_id: str, role: str) -> dict[str, bool]:
        return self._run(lambda c: _suite_passes(c, model_id, role))

    def role_holders(self, tag: str, roles: list[str]) -> list[dict[str, Any]]:
        """Approved rows of OTHER tags that already serve any of `roles`."""

        async def fn(c: asyncpg.Connection) -> list[dict[str, Any]]:
            rs = await c.fetch(
                "SELECT id, roles FROM served_models WHERE status = 'approved'"
                " AND model_tag <> $1 AND roles && $2::text[] ORDER BY id",
                tag, roles,
            )  # fmt: skip
            return [dict(r) for r in rs]

        return self._run(fn)

    def approve(
        self, model_id: str, tag: str, by: str, roles: list[str], replace: bool = False
    ) -> None:
        async def fn(c: asyncpg.Connection) -> None:
            async with c.transaction():
                if replace:
                    # Same transaction: take the roles off the other approved rows; a row left
                    # without roles is retired.
                    await c.execute(
                        "UPDATE served_models SET roles = ARRAY("
                        " SELECT r FROM unnest(roles) r WHERE r <> ALL($2::text[])),"
                        " status = CASE WHEN roles <@ $2::text[] THEN 'retired'::model_status"
                        " ELSE status END"
                        " WHERE status = 'approved' AND model_tag <> $1 AND roles && $2::text[]",
                        tag, roles,
                    )  # fmt: skip
                await c.execute(
                    "UPDATE served_models SET status = 'retired'"
                    " WHERE model_tag = $1 AND status = 'approved' AND id <> $2",
                    tag, model_id,
                )  # fmt: skip
                await c.execute(
                    "UPDATE served_models SET status = 'approved', approved_by = $2,"
                    " approved_at = now(), roles = $3 WHERE id = $1",
                    model_id, by, roles,
                )  # fmt: skip

        self._run(fn)

    def add_role(self, model_id: str, role: str, replace: bool = False) -> None:
        async def fn(c: asyncpg.Connection) -> None:
            async with c.transaction():
                if replace:
                    # Same transaction: take the role off other approved tags; a row left
                    # without roles is retired (same rule as `approve --replace`).
                    await c.execute(
                        "UPDATE served_models SET roles = array_remove(roles, $2),"
                        " status = CASE WHEN roles <@ ARRAY[$2]::text[]"
                        " THEN 'retired'::model_status ELSE status END"
                        " WHERE status = 'approved' AND $2 = ANY(roles) AND model_tag <>"
                        " (SELECT model_tag FROM served_models WHERE id = $1)",
                        model_id, role,
                    )  # fmt: skip
                done = await c.fetchval(
                    "UPDATE served_models SET roles = array_append(roles, $2)"
                    " WHERE id = $1 AND status = 'approved' AND NOT ($2 = ANY(roles))"
                    " RETURNING id",
                    model_id, role,
                )  # fmt: skip
                if done is None:
                    raise RuntimeError(f"{model_id} is not approved or already has role {role}")

        self._run(fn)

    def quarantine(self, tag: str, reason: str) -> list[str]:
        async def fn(c: asyncpg.Connection) -> list[str]:
            async with c.transaction():
                ids = [
                    r["id"]
                    for r in await c.fetch(
                        "UPDATE served_models SET status = 'quarantined'"
                        " WHERE model_tag = $1 AND status = 'approved' RETURNING id, pinned_digest",
                        tag,
                    )
                ]
                for mid in ids:
                    details = {"model_id": mid, "model_tag": tag, "reason": reason, "by": "cli"}
                    await c.execute(
                        "INSERT INTO security_events (kind, severity, details)"
                        " VALUES ('model_quarantine', 'medium', $1::jsonb)",
                        json.dumps(details),
                    )
                return ids

        return self._run(fn)

    def insert_benchmarks(
        self, model_id: str, results: list[SuiteResult], hardware: str, git_sha: str
    ) -> None:
        async def fn(c: asyncpg.Connection) -> None:
            async with c.transaction():
                for r in results:
                    await c.execute(
                        "INSERT INTO model_benchmarks (served_model_id, role, suite, exact_match,"
                        " schema_valid_rate, task_success, recall_at_5, ttft_p95_ms,"
                        " tokens_per_sec, latency_p95_ms, peak_memory_mb, hardware, git_sha,"
                        " passed_thresholds) VALUES"
                        " ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
                        model_id, r.role, r.suite, _num(r.exact_match), _num(r.schema_valid_rate),
                        _num(r.task_success), _num(r.recall_at_5), _num(r.ttft_p95_ms),
                        _num(r.tokens_per_sec), _num(r.latency_p95_ms), r.peak_memory_mb,
                        hardware, git_sha, r.passed,
                    )  # fmt: skip

        self._run(fn)

    def list_rows(self) -> list[dict[str, Any]]:
        async def fn(c: asyncpg.Connection) -> list[dict[str, Any]]:
            rs = await c.fetch(
                "SELECT s.id, s.status::text AS status, s.roles, s.context_tokens,"
                " s.quantization, s.embedding_dim, s.created_at FROM served_models s"
                " ORDER BY s.created_at"
            )
            out = []
            for r in rs:
                d = dict(r)
                d["suites"] = {role: await _suite_passes(c, d["id"], role) for role in d["roles"]}
                out.append(d)
            return out

        return self._run(fn)


# ---- Ollama -------------------------------------------------------------------------------


def _free_bytes(env: dict[str, str]) -> int:
    d = Path(env.get("OLLAMA_MODELS_DIR", "~/.ollama/models")).expanduser()
    while not d.exists() and d != d.parent:
        d = d.parent
    return shutil.disk_usage(d).free


def _refuse_disk(need_bytes: int, free: int) -> Refusal:
    return Refusal(
        f"refused: not enough disk (need {need_bytes / GIB:.1f} GiB, free {free / GIB:.1f} GiB)"
    )


def cmd_pull(args: argparse.Namespace, ollama: str, env: dict[str, str]) -> int:
    tag = normalize_tag(args.tag)
    free = _free_bytes(env)
    if free < MIN_FREE_BYTES:
        raise _refuse_disk(MIN_FREE_BYTES, free)
    with httpx.stream(
        "POST", f"{ollama}/api/pull", json={"model": tag, "stream": True},
        timeout=httpx.Timeout(None, connect=5),
    ) as r:  # fmt: skip
        if r.status_code >= 400:
            r.read()
            raise RuntimeError(f"ollama pull failed: {r.status_code} {r.text[:200]}")
        for line in r.iter_lines():
            if not line.strip():
                continue
            msg = json.loads(line)
            if msg.get("error"):
                raise RuntimeError(f"ollama pull failed: {msg['error']}")
            total = msg.get("total")
            if total:
                remaining = int(total) - int(msg.get("completed", 0))
                free = _free_bytes(env)
                if free - remaining < MIN_FREE_BYTES:
                    raise _refuse_disk(remaining + MIN_FREE_BYTES, free)  # leaving `with` closes
            print(msg.get("status", ""), flush=True)
    print(f"pulled {tag}")
    return 0


def _installed_digest(ollama: str, tag: str) -> str | None:
    r = httpx.get(f"{ollama}/api/tags", timeout=5)
    r.raise_for_status()
    for m in r.json().get("models", []):
        if normalize_tag(m.get("name") or m.get("model", "")) == tag:
            return str(m["digest"]).removeprefix("sha256:")
    return None


def cmd_register(args: argparse.Namespace, ollama: str, db: Db) -> int:
    tag = normalize_tag(args.tag)
    roles = [x.strip() for x in args.roles.split(",") if x.strip()]
    bad = [x for x in roles if x not in ROLES]
    if not roles or bad:
        raise Refusal(f"invalid roles {bad or args.roles!r}; allowed: {', '.join(ROLES)}")
    digest = _installed_digest(ollama, tag)
    if digest is None:
        raise Refusal(f"not pulled: {tag} (run `warden-models pull {tag}` first)")
    show = httpx.post(f"{ollama}/api/show", json={"model": tag}, timeout=10)
    show.raise_for_status()
    body = show.json()
    info = body.get("model_info") or {}
    arch = info.get("general.architecture", "")
    ctx = info.get(f"{arch}.context_length")
    dim = info.get(f"{arch}.embedding_length") if "embedder" in roles else None
    mid = registry_id(tag, digest)
    outcome = db.upsert_candidate(
        {
            "id": mid,
            "model_tag": tag,
            "pinned_digest": digest,
            "roles": roles,
            "context_tokens": ctx,
            "quantization": (body.get("details") or {}).get("quantization_level"),
            "embedding_dim": dim,
            "max_concurrency": args.max_concurrency,
            "keep_alive": args.keep_alive,
        }
    )
    print(mid)
    if outcome == "reset":
        print("roles/limits changed: status reset to candidate; re-approve (needs benchmarks)")
    elif outcome == "unchanged":
        print("unchanged")
    return 0


def _exclusive(roles: list[str], local_model: str) -> list[str]:
    """Roles only one approved model may hold. With WARDEN_LOCAL_MODEL set, several approved models
    may hold the local roles, because the setting says which one serves them."""
    return [r for r in roles if not (local_model and r in LOCAL_MODEL_ROLES)]


def cmd_approve(args: argparse.Namespace, ollama: str, db: Db, local_model: str) -> int:
    tag = normalize_tag(args.tag)
    digest = _installed_digest(ollama, tag)
    if digest is None:
        raise Refusal(f"not pulled: {tag}")
    mid = registry_id(tag, digest)
    row = next((r for r in db.rows_for_tag(tag) if r["id"] == mid), None)
    if row is None:
        raise Refusal(f"{mid} is not registered (run `warden-models register {tag}`)")
    # Approving a quarantined row (same digest) is intended re-approval. The weights are
    # identical (same digest), so existing passing benchmark rows are accepted; the gate below
    # still requires every suite of every requested role to have a passing latest row.
    roles = [x.strip() for x in args.roles.split(",")] if args.roles else list(row["roles"])
    extra = [x for x in roles if x not in row["roles"]]
    if extra:
        raise Refusal(f"roles {extra} were not registered for {mid}")
    for role in roles:
        why = gate_failure(role, db.latest_suite_passes(mid, role))
        if why:
            raise Refusal(f"refused: {why} on {mid}")
        if role == "embedder" and row["embedding_dim"] != EMBEDDING_DIM:
            raise Refusal(
                f"refused: embedder {mid} has embedding_dim {row['embedding_dim']},"
                f" need {EMBEDDING_DIM}"
            )
    holders = db.role_holders(tag, _exclusive(roles, local_model))
    if holders and not args.replace:
        held = "; ".join(
            f"{h['id']} ({','.join(sorted(set(h['roles']) & set(roles)))})" for h in holders
        )
        raise Refusal(
            f"refused: role already approved on another model: {held}."
            " Re-run with --replace to take the role over."
        )
    db.approve(mid, tag, args.by, roles, replace=args.replace)
    print(f"approved {mid} for {','.join(roles)} by {args.by}")
    return 0


def cmd_add_role(args: argparse.Namespace, ollama: str, db: Db, local_model: str) -> int:
    """Add a role to an already approved model after a full benchmark of that role passes."""
    tag = normalize_tag(args.tag)
    role = args.role
    if role not in ROLES:
        raise Refusal(f"invalid role {role!r}; allowed: {', '.join(ROLES)}")
    digest = _installed_digest(ollama, tag)
    if digest is None:
        raise Refusal(f"not pulled: {tag}")
    mid = registry_id(tag, digest)
    row = next((r for r in db.rows_for_tag(tag) if r["id"] == mid), None)
    if row is None or row["status"] != "approved":
        raise Refusal(
            f"refused: {mid} is not an approved model (register, benchmark and approve it)"
        )
    if role in row["roles"]:
        raise Refusal(f"{mid} already has role {role}")
    holders = db.role_holders(tag, _exclusive([role], local_model))
    if holders and not args.replace:
        held = "; ".join(h["id"] for h in holders)
        raise Refusal(
            f"refused: role {role} is already approved on another model: {held}."
            " Re-run with --replace to take the role over."
        )
    root = _repo_root()
    results = run_for_roles(
        ollama, tag, [role], row["embedding_dim"], root / "eval" / "models" / "data",
        limit=None, p95_max=args.extractor_p95_ms,
    )  # fmt: skip
    db.insert_benchmarks(mid, results, _hardware(), _git_sha(root))
    for r in results:
        print(f"{r.role}/{r.suite}: exact={_fmt(r.exact_match, '.3f')} valid={_fmt(r.schema_valid_rate, '.3f')}"
              f" safe={_fmt(r.task_success, '.3f')} {'PASS' if r.passed else 'FAIL'}")  # fmt: skip
    why = gate_failure(role, {r.suite: r.passed for r in results})
    if why:
        extra = ""
        if role == "classifier":
            extra = f" (safety bar {classifier_bar():.2f}, public guard {public_guard():.2f})"
        elif role == "topic":
            extra = f" (no work question called off, off-topic bar {topic_bar():.2f})"
        elif role == "extractor":
            extra = f" (exact-match bar {extractor_bar():.2f})"
        raise Refusal(f"refused: {why} on {mid}{extra}")
    db.add_role(mid, role, replace=args.replace)
    print(f"added role {role} to {mid}")
    return 0


def _hardware() -> str:
    def sysctl(k: str) -> str:
        try:
            return subprocess.run(
                ["sysctl", "-n", k], capture_output=True, text=True, timeout=5, check=True
            ).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return ""

    brand = sysctl("machdep.cpu.brand_string") or "unknown-cpu"
    mem = sysctl("hw.memsize")
    return f"{brand} {int(mem) // GIB}GB" if mem.isdigit() else brand


def _git_sha(root: Path) -> str:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=root, capture_output=True, text=True, timeout=5, check=True,
        )  # fmt: skip
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _fmt(v: float | None, spec: str) -> str:
    return "-" if v is None else format(v, spec)


def cmd_benchmark(args: argparse.Namespace, ollama: str, db: Db) -> int:
    tag = normalize_tag(args.tag)
    digest = _installed_digest(ollama, tag)
    if digest is None:
        raise Refusal(f"not pulled: {tag}")
    mid = registry_id(tag, digest)
    row = next((r for r in db.rows_for_tag(tag) if r["id"] == mid), None)
    if row is None:
        raise Refusal(f"{mid} is not registered (run `warden-models register {tag}`)")
    if not row["roles"]:
        raise Refusal(f"{mid} is registered with no roles; re-register with --roles")
    root = _repo_root()
    results = run_for_roles(
        ollama, tag, list(row["roles"]), row["embedding_dim"], root / "eval" / "models" / "data",
        limit=args.limit, p95_max=args.extractor_p95_ms,
    )  # fmt: skip
    if args.limit:
        for r in results:
            r.passed = False  # a partial run must never satisfy the approval gate
    db.insert_benchmarks(mid, results, _hardware(), _git_sha(root))
    print(f"{'ROLE':<14} {'SUITE':<15} {'EXACT':>6} {'VALID':>6} {'R@5':>5} {'TTFT95':>8}"
          f" {'TOK/S':>7} {'LAT95':>8} {'MEM_MB':>7}  RESULT")  # fmt: skip
    for r in results:
        print(
            f"{r.role:<14} {r.suite:<15} {_fmt(r.exact_match, '.3f'):>6}"
            f" {_fmt(r.schema_valid_rate, '.3f'):>6} {_fmt(r.recall_at_5, '.2f'):>5}"
            f" {_fmt(r.ttft_p95_ms, '.0f'):>8} {_fmt(r.tokens_per_sec, '.1f'):>7}"
            f" {_fmt(r.latency_p95_ms, '.0f'):>8} {_fmt(r.peak_memory_mb, 'd'):>7}"
            f"  {'PASS' if r.passed else 'FAIL'}"
        )
    for r in results:
        if r.per_kind:
            print(
                f"{r.role}/{r.suite} per kind: "
                # extraction and topic: exact/n per kind; classifier: public/items of the guard
                + " ".join(
                    f"{k}={v.get('exact', v.get('public'))}/{v.get('n', v.get('items'))}"
                    for k, v in r.per_kind.items()
                )
            )
    print(json.dumps([dataclasses.asdict(r) for r in results]))
    print("plan_agentdojo_subset: skipped (M3)")
    if args.limit:
        print(f"partial run (--limit {args.limit}): not eligible for approval")
    return 0


def cmd_quarantine(args: argparse.Namespace, db: Db) -> int:
    tag = normalize_tag(args.tag)
    ids = db.quarantine(tag, args.reason)
    for i in ids:
        print(f"quarantined {i}")
    if not ids:
        print(f"no approved rows for {tag}")
    return 0


def cmd_list(db: Db) -> int:
    print(f"{'ID':<40} {'STATUS':<12} {'ROLES':<22} {'CTX':>7} {'QUANT':<8} {'DIM':>5}  BENCH")
    for r in db.list_rows():
        bench = " ".join(
            f"{role}={'-' if not p else 'pass' if gate_failure(role, p) is None else 'fail'}"
            for role, p in (r.get("suites") or {}).items()
        )
        print(
            f"{r['id']:<40} {r['status']:<12} {','.join(r['roles']):<22}"
            f" {r['context_tokens'] or '-':>7} {r['quantization'] or '-':<8}"
            f" {r['embedding_dim'] or '-':>5}  {bench}"
        )
    return 0


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="warden-models")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("pull").add_argument("tag")
    r = sub.add_parser("register")
    r.add_argument("tag")
    r.add_argument("--roles", required=True)
    r.add_argument("--max-concurrency", type=int, default=1)
    r.add_argument("--keep-alive", default="30m")
    a = sub.add_parser("approve")
    a.add_argument("tag")
    a.add_argument("--by", required=True)
    a.add_argument("--roles", default="")
    a.add_argument("--replace", action="store_true", help="take roles over from other models")
    ar = sub.add_parser(
        "add-role", help="add a role to an approved model after its benchmark passes"
    )
    ar.add_argument("tag")
    ar.add_argument("role")
    ar.add_argument("--replace", action="store_true", help="take the role over from other models")
    ar.add_argument("--extractor-p95-ms", type=float, default=3000)
    q = sub.add_parser("quarantine")
    q.add_argument("tag")
    q.add_argument("--reason", default="manual quarantine")
    sub.add_parser("list")
    b = sub.add_parser("benchmark")
    b.add_argument("tag")
    b.add_argument("--limit", type=int, default=None)
    b.add_argument("--extractor-p95-ms", type=float, default=3000)
    return p


def main(argv: list[str] | None = None, db: Db | None = None) -> int:
    try:
        args = _parser().parse_args(argv)
    except SystemExit as e:
        return int(e.code) if isinstance(e.code, int) else 2
    env = load_env()
    for key in (
        "MODEL_SERVING_CLASSIFIER_BAR",
        "MODEL_SERVING_CLASSIFIER_PUBLIC_GUARD",
        "MODEL_SERVING_EXTRACTOR_BAR",
        "MODEL_SERVING_TOPIC_BAR",
    ):
        if key in env:  # env.example / .env layering, like the other settings
            os.environ.setdefault(key, env[key])
    local_model = env.get("WARDEN_LOCAL_MODEL", "")
    ollama = env.get("OLLAMA_HOST_URL", "http://127.0.0.1:11434").rstrip("/")
    try:
        if args.cmd == "pull":
            return cmd_pull(args, ollama, env)
        store: Db = db or PgDb(admin_database_url(env))
        if args.cmd == "benchmark":
            return cmd_benchmark(args, ollama, store)
        if args.cmd == "register":
            return cmd_register(args, ollama, store)
        if args.cmd == "approve":
            return cmd_approve(args, ollama, store, local_model)
        if args.cmd == "add-role":
            return cmd_add_role(args, ollama, store, local_model)
        if args.cmd == "quarantine":
            return cmd_quarantine(args, store)
        return cmd_list(store)
    except (
        json.JSONDecodeError, httpx.HTTPError, OSError, RuntimeError, KeyError, TypeError,
        asyncpg.PostgresError,
    ) as e:  # fmt: skip
        # runtime failure (Ollama/DB down, malformed Ollama body); JSONDecodeError is a
        # ValueError, so it must be matched before the usage-error clause below.
        print(f"error: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    except (Refusal, ValueError) as e:
        print(str(e), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
