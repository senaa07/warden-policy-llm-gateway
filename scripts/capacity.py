"""Measure what each stage can do at 1, 2, 3, 4, 6, 8, 12, 16 ... parallel requests (`make capacity`).

Per stage: throughput, p50 and p95 at each level. The knee is the last level where throughput still
grew by 10 % and p95 stayed inside the stage's limit with no errors; limit = floor(knee x 0.875), at
least 1. Nothing is applied: the script prints the lines for env.example / .env.

Synthetic input only, varied per request (no saved answer or reused prompt can flatter the result).
Everything goes through the normal gateways (LiteLLM, the firewall); Claude is never called.
Secrets come from the environment or from the running api container (`docker exec ... printenv`);
.env files are never read. `--dry-run` shows the plan and touches nothing.
"""

import argparse
import asyncio
import json
import math
import os
import platform
import random
import re
import statistics
import subprocess
import sys
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

import httpx

LEVELS = (1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64)
CITIES = (
    "Berlin",
    "Paris",
    "Madrid",
    "Rome",
    "Vienna",
    "Oslo",
    "Prague",
    "Dublin",
    "Lisbon",
    "Athens",
)
MIN_LEVEL_S = 6.0
MIN_REQUESTS = 8  # per level
STAGE_BUDGET_S = 180.0
GROWTH = 0.10
TARGET = 0.875
ROOT = Path(__file__).resolve().parents[1]
ENV_NAME = {
    "plan": "WARDEN_LIMIT_PLAN",
    "extract": "WARDEN_LIMIT_EXTRACT",
    "model": "WARDEN_LIMIT_MODEL",
    "tool": "WARDEN_LIMIT_TOOL",
    "control": "WARDEN_LIMIT_CONTROL",
}


@dataclass
class Level:
    c: int
    n: int
    throughput: float  # requests per second
    p50: float  # seconds
    p95: float
    errors: int
    p95_by_kind: dict[str, float] = field(default_factory=dict)


def percentile(xs: list[float], q: float) -> float:
    if not xs:
        return math.inf
    s = sorted(xs)
    return s[min(len(s) - 1, math.ceil(q * len(s)) - 1)]


def level_ok(lv: Level, p95_limits: dict[str, float]) -> bool:
    if lv.errors:
        return False
    kinds = lv.p95_by_kind or {"": lv.p95}
    return all(p <= p95_limits.get(k, max(p95_limits.values())) for k, p in kinds.items())


def knee_of(levels: list[Level], p95_limits: dict[str, float]) -> int | None:
    """The highest good level that brought at least 10 % more throughput than the knee before it.
    A level over the p95 limit or with an error ends the search; one level without growth does not
    (it can be noise). None: even level 1 is not good."""
    knee: Level | None = None
    for lv in levels:
        if not level_ok(lv, p95_limits):
            break
        if knee is None or lv.throughput >= knee.throughput * (1 + GROWTH):
            knee = lv
    return knee.c if knee else None


def limit_of(knee: int | None) -> int:
    return max(1, math.floor((knee or 1) * TARGET))


# ---- synthetic input -------------------------------------------------------------------------

_WORDS = [
    "invoice",
    "quarterly",
    "treasury",
    "returns",
    "ledger",
    "vendor",
    "payment",
    "calendar",
    "meeting",
    "budget",
    "forecast",
    "approval",
    "policy",
    "region",
    "account",
    "report",
    "summary",
    "customer",
    "contract",
    "renewal",
    "audit",
    "transfer",
    "incident",
    "review",
    "roadmap",
    "hiring",
    "deadline",
    "supplier",
    "shipment",
    "warehouse",
    "revenue",
    "margin",
    "risk",
]


def text_of(chars: int, nonce: str) -> str:
    """About `chars` characters of plausible prose; the nonce leads, so no prefix is ever shared."""
    rnd = random.Random(nonce)
    out, n = [f"[{nonce}]"], 0
    while n < chars:
        w = rnd.choice(_WORDS) + rnd.choice([" ", " ", " ", ". ", ", "])
        out.append(w)
        n += len(w)
    return "".join(out)


def nonce() -> str:
    return uuid.uuid4().hex[:12]


# ---- environment -----------------------------------------------------------------------------


def sh(args: list[str], stdin: str | None = None) -> str:
    r = subprocess.run(args, capture_output=True, text=True, input=stdin, check=False, cwd=ROOT)
    if r.returncode:
        raise RuntimeError(f"{args[0]} {args[1]} failed: {r.stderr.strip()[:200]}")
    return r.stdout


def container(service: str) -> str:
    out = sh(
        ["docker", "ps", "-q", "--filter", f"label=com.docker.compose.service={service}"]
    ).split()
    if not out:
        raise RuntimeError(f"no running container for {service}")
    return out[0]


def secret(name: str, service: str = "api") -> str:
    v = os.environ.get(name) or sh(["docker", "exec", container(service), "printenv", name]).strip()
    if not v:
        raise RuntimeError(f"{name} is not set (environment or {service} container)")
    return v


def short_machine() -> str:
    """Chip and memory (never the host name, which holds a person's name)."""
    try:
        chip = sh(["sysctl", "-n", "machdep.cpu.brand_string"]).strip()
        gb = int(sh(["sysctl", "-n", "hw.memsize"])) // 2**30
        name = f"{chip}-{gb}gb"
    except (RuntimeError, OSError, ValueError):
        name = platform.machine()
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "machine"


# ---- stage requests --------------------------------------------------------------------------
# A request is an async callable returning the kind it measured ("plan", "extract", ...); it raises
# on any failure.

Req = Callable[[], Awaitable[str]]


@dataclass
class Stage:
    name: str
    p95_limits: dict[str, float]
    needs: str
    make: Callable[["Ctx"], Req]


@dataclass
class Ctx:
    client: Any  # httpx.AsyncClient
    gateway: str
    firewall: str
    keys: dict[str, str]
    tool: "ToolRun | None" = None


def chat(role: str, kind: str, chars: int, max_tokens: int, system: str) -> Callable[[Ctx], Req]:
    def make(ctx: Ctx) -> Req:
        async def go() -> str:
            body = {
                "model": role,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": text_of(chars, nonce())},
                ],
                "max_tokens": max_tokens,
                "temperature": 0.7,
            }
            r = await ctx.client.post(
                f"{ctx.gateway}/v1/chat/completions",
                json=body,
                headers={"Authorization": f"Bearer {ctx.keys[role]}"},
            )
            r.raise_for_status()
            return kind

        return go

    return make


def embed(ctx: Ctx) -> Req:
    async def go() -> str:
        r = await ctx.client.post(
            f"{ctx.gateway}/v1/embeddings",
            json={"model": "embedder", "input": text_of(1500, nonce())},
            headers={"Authorization": f"Bearer {ctx.keys['embedder']}"},
        )
        r.raise_for_status()
        return "embed"

    return go


class ToolRun:
    """One test run, made by this script (a row for the live agent and user, started at the firewall
    like the api does). Its tool calls are the measured reads. `end` ends it; the audit rows the
    firewall wrote stay (they are append-only)."""

    def __init__(self, ctx: Ctx, token: Callable[[], str]) -> None:
        self.ctx, self.token = ctx, token
        self.run_id = ""
        self.runs: list[str] = []
        self.stock: list[tuple[str, str, int]] = []  # (run, capability, step) not used yet

    def auth(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token()}"}

    async def start(self, user: str = "priya", agent: str = "agent:ops-assistant") -> None:
        pg = container("postgres")
        run_id = f"run_cap{uuid.uuid4().hex[:11]}"
        sql = (
            "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, mode) "
            f"SELECT '{run_id}', a.id, '{user}', b.sha256, 'warden' FROM agents a "
            "JOIN policy_bundles b ON b.id = a.policy_bundle_id "
            f"WHERE a.id = '{agent}' AND b.status = 'active' AND a.suspended_at IS NULL"
        )
        args = ["docker", "exec", "-i", pg, "psql", "-U", "warden", "-d", "warden", "-Atq"]
        out = await asyncio.to_thread(sh, args, sql)
        if "INSERT 0 1" not in out and out.strip() not in ("", "INSERT 0 1"):
            raise RuntimeError("test run not created")
        self.runs.append(run_id)
        r = await self.ctx.client.post(
            f"{self.ctx.firewall}/v1/runs/{run_id}/start",
            json={"agent_id": agent, "user_id": user, "query": "capacity measurement"},
            headers=self.auth(),
        )
        r.raise_for_status()
        self.run_id = run_id
        cap = r.json()["capability"]
        self.stock.append((run_id, cap, 1))

    async def prepare(self, c: int) -> int:
        """One started run per request. The first tool call of a run starts its sandbox (seconds), the
        next ones take milliseconds, and a real run makes one or two calls: the start is the load.
        The runs of the level before are ended first, so their sandboxes are gone."""
        await self.end()
        n = max(MIN_REQUESTS, 3 * c)
        for _ in range(n):
            await self.start()
        return n

    async def read(self) -> str:
        run_id, cap, step = self.stock.pop()
        r = await self.ctx.client.post(
            f"{self.ctx.firewall}/v1/toolcalls",
            json={
                "run_id": run_id,
                "step": step,
                "tool": "weather.get_forecast",
                "args": {"city": {"literal": random.choice(CITIES)}},
                "executor": "sandbox",
            },
            headers={**self.auth(), "X-Warden-Capability": f"Capability {cap}"},
        )
        r.raise_for_status()
        if r.json().get("status") != "allowed":
            raise RuntimeError("read tool call not allowed")
        return "tool"

    async def outcome(self) -> str:
        # a control step is a state read and a write in Postgres plus a Redis publish; this is the
        # nearest call that goes through the firewall without a tool or a model: the stored outcome
        r = await self.ctx.client.get(
            f"{self.ctx.firewall}/v1/runs/{self.run_id}/steps/1/outcome", headers=self.auth()
        )
        if r.status_code >= 500:
            r.raise_for_status()
        return "control"

    async def end(self) -> None:
        for run_id in self.runs:
            await self.ctx.client.post(
                f"{self.ctx.firewall}/v1/runs/{run_id}/end", headers=self.auth()
            )
        self.runs, self.stock = [], []


PLAN_SYS = "You plan tool calls for an assistant. Answer with a short JSON plan."
EXTRACT_SYS = "Extract the amounts and names from the text. Answer with JSON."
STAGES = [
    Stage(
        "plan",
        {"plan": 60},
        "planner-local key",
        chat("planner-local", "plan", 8000, 300, PLAN_SYS),
    ),
    Stage(
        "extract",
        {"extract": 30},
        "extractor key",
        chat("extractor", "extract", 6000, 150, EXTRACT_SYS),
    ),
    Stage(
        "classifier",
        {"classify": 5},
        "classifier key",
        chat("classifier", "classify", 1200, 8, "Label the text."),
    ),
    Stage("embed", {"embed": 5}, "embedder key", embed),
]


def mixed(ctx: Ctx) -> Req:
    a, b = STAGES[0].make(ctx), STAGES[1].make(ctx)
    count = iter(range(10**9))

    async def go() -> str:
        return await (a if next(count) % 2 == 0 else b)()

    return go


STAGES.insert(
    2,
    Stage("model", {"plan": 60, "extract": 30}, "planner-local and extractor keys", mixed),
)
STAGES.append(
    Stage("tool", {"tool": 10}, "api secret, a live agent and user", lambda c: c.tool.read)
)  # type: ignore[union-attr]
STAGES.append(
    Stage("control", {"control": 1}, "api secret, a live agent and user", lambda c: c.tool.outcome)
)  # type: ignore[union-attr]


# ---- measuring -------------------------------------------------------------------------------


async def run_level(make: Req, c: int, n: int, min_s: float = 0.0) -> Level:
    """`c` workers until `n` requests are sent and `min_s` has passed (a fast stage needs the time:
    a handful of requests of a few milliseconds is noise)."""
    sent = 0
    lat: list[tuple[str, float]] = []
    errors = 0

    async def one() -> None:
        nonlocal errors, sent
        while errors == 0 and (sent < n or time.monotonic() - t0 < min_s):
            sent += 1
            t = time.monotonic()
            try:
                kind = await make()
            except (
                httpx.HTTPError,
                RuntimeError,
                KeyError,
                ValueError,
            ):  # counted, never the content
                errors += 1
                return
            lat.append((kind, time.monotonic() - t))

    t0 = time.monotonic()
    await asyncio.gather(*(one() for _ in range(c)))
    wall = time.monotonic() - t0
    xs = [x for _, x in lat]
    kinds = {k: percentile([x for kk, x in lat if kk == k], 0.95) for k in {k for k, _ in lat}}
    return Level(
        c, sent, len(lat) / wall if wall else 0.0,
        statistics.median(xs) if xs else math.inf, percentile(xs, 0.95), errors, kinds,
    )  # fmt: skip


def docker_stats() -> dict[str, dict[str, str]]:
    try:
        # this project's containers only: the result file is committed
        own = sh(["docker", "ps", "-q", "--filter", "name=^warden-"]).split()
        out = sh(["docker", "stats", "--no-stream", "--format", "{{json .}}", *own])
    except (RuntimeError, OSError):
        return {}
    rows = [json.loads(x) for x in out.splitlines() if x.strip()]
    return {
        r["Name"]: {"cpu": r["CPUPerc"], "mem": r["MemUsage"].split("/")[0].strip()} for r in rows
    }


async def measure(
    stage: Stage,
    make: Req,
    budget_s: float,
    log: Callable[[str], None],
    prepare: Callable[[int], Awaitable[int]] | None = None,
) -> tuple[list[Level], list[dict[str, Any]]]:
    levels: list[Level] = []
    stats: list[dict[str, Any]] = []
    if prepare is not None:
        await prepare(1)
    await asyncio.gather(*(make() for _ in range(2)), return_exceptions=True)  # warm up
    t0 = time.monotonic()
    for c in LEVELS:
        n, min_s = max(MIN_REQUESTS, 2 * c), MIN_LEVEL_S
        if prepare is not None:  # a fixed number of requests, made ready outside the timing
            n, min_s = await prepare(c), 0.0
        lv = await run_level(make, c, n, min_s)
        levels.append(lv)
        stats.append(await asyncio.to_thread(docker_stats))
        log(
            f"  c={c:<3} {lv.throughput:6.2f}/s  p50 {lv.p50:7.2f}s  p95 {lv.p95:7.2f}s  errors {lv.errors}"
        )
        knee = knee_of(levels, stage.p95_limits)
        flat = len(levels) - 1 - next((i for i, x in enumerate(levels) if x.c == knee), 0)
        if not level_ok(lv, stage.p95_limits) or flat >= 2 or time.monotonic() - t0 > budget_s:
            break
    return levels, stats


def result_of(stage: Stage, levels: list[Level]) -> dict[str, Any]:
    knee = knee_of(levels, stage.p95_limits)
    return {
        "knee": knee,
        "limit": limit_of(knee),
        "p95_limit_s": stage.p95_limits,
        "levels": [
            {"parallel": lv.c, "requests": lv.n, "throughput_per_s": round(lv.throughput, 3),
             "p50_s": round(lv.p50, 3), "p95_s": round(lv.p95, 3), "errors": lv.errors}
            for lv in levels
        ],
    }  # fmt: skip


def table(results: dict[str, dict[str, Any]]) -> str:
    rows = ["stage       knee  limit  best/s   p95 at knee"]
    for name, r in results.items():
        lv = [x for x in r["levels"] if x["parallel"] == r["knee"]]
        best = max((x["throughput_per_s"] for x in r["levels"]), default=0)
        p95 = f"{lv[0]['p95_s']:.2f}s" if lv else "-"
        rows.append(f"{name:<11} {r['knee'] or '-':>4}  {r['limit']:>5}  {best:>6.2f}   {p95}")
    return "\n".join(rows)


def settings_lines(results: dict[str, dict[str, Any]]) -> list[str]:
    return [f"{ENV_NAME[k]}={r['limit']}" for k, r in results.items() if k in ENV_NAME]


def models() -> list[str]:
    try:
        sql = "SELECT model_tag || ' ' || array_to_string(roles, ',') FROM served_models WHERE status = 'approved'"
        out = sh(
            [
                "docker",
                "exec",
                "-i",
                container("postgres"),
                "psql",
                "-U",
                "warden",
                "-d",
                "warden",
                "-Atq",
            ],
            sql,
        )
        return sorted(out.split("\n")[:-1])
    except (RuntimeError, OSError):
        return []


async def main_async(args: argparse.Namespace) -> int:
    import httpx
    from warden_common.service_token import mint

    names = args.stage or [s.name for s in STAGES]
    chosen = [s for s in STAGES if s.name in names]
    env = os.environ
    gateway = env.get("GATEWAY_URL", f"http://127.0.0.1:{env.get('GATEWAY_HOST_PORT', '4000')}")
    firewall = env.get("FIREWALL_URL", f"http://127.0.0.1:{env.get('FIREWALL_HOST_PORT', '18080')}")
    keys = {
        role: secret(f"LITELLM_KEY_{role.upper().replace('-', '_')}")
        for role in ("planner-local", "extractor", "classifier", "embedder")
    }
    api_secret = secret("WARDEN_SERVICE_SECRET")
    results: dict[str, dict[str, Any]] = {}
    async with httpx.AsyncClient(timeout=httpx.Timeout(args.timeout, connect=5)) as client:
        ctx = Ctx(client, gateway, firewall, keys)
        if {"tool", "control"} & {s.name for s in chosen}:
            ctx.tool = ToolRun(ctx, lambda: mint(api_secret, "api", "firewall"))
            await ctx.tool.start()
        try:
            for st in chosen:
                print(f"{st.name}:")
                levels, stats = await measure(
                    st,
                    st.make(ctx),
                    args.budget,
                    print,
                    ctx.tool.prepare if ctx.tool and st.name == "tool" else None,
                )
                results[st.name] = result_of(st, levels) | {"containers": stats}
        finally:
            if ctx.tool:
                await ctx.tool.end()
    print("\n" + table(results))
    out = {
        "date": date.today().isoformat(),
        "machine": short_machine(),
        "platform": f"{platform.system()} {platform.machine()}",
        "models": models(),
        "stages": results,
    }
    path = ROOT / "docs" / "capacity" / f"{out['date']}-{out['machine']}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=2) + "\n")
    print(
        f"\nwritten: {path.relative_to(ROOT)}\nput into .env (nothing is changed by this script):"
    )
    print("\n".join(settings_lines(results)))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument(
        "--stage",
        action="append",
        choices=[s.name for s in STAGES],
        help="only this stage (repeatable)",
    )
    ap.add_argument(
        "--budget", type=float, default=STAGE_BUDGET_S, help="seconds per stage (default 180)"
    )
    ap.add_argument("--timeout", type=float, default=90, help="seconds per request")
    ap.add_argument("--dry-run", action="store_true", help="show the plan; send nothing")
    args = ap.parse_args()
    if args.dry_run:
        print(
            f"levels {LEVELS}, at least {MIN_REQUESTS} requests each, {args.budget:.0f}s per stage"
        )
        for s in STAGES:
            if not args.stage or s.name in args.stage:
                print(f"  {s.name:<10} p95 limit {s.p95_limits}  needs: {s.needs}")
        print(
            "model stages above the model-serving cap need MODEL_SERVING_MEASURE_CONCURRENCY (runbook)."
        )
        print(f"result: docs/capacity/{date.today()}-{short_machine()}.json")
        return 0
    try:
        return asyncio.run(main_async(args))
    except RuntimeError as e:
        print(f"capacity: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
