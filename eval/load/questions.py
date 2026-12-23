"""Many users asking full questions at once, through the web API: `make load-questions`.

Only the make target runs this: it backs the stack up first, raises the run limit and restores it
afterwards (scripts/eval_golden.sh). Read-only golden questions, the local model, no judge.
It measures and records; it changes nothing in the app.
"""

import json
import math
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests/golden")]
import collect  # type: ignore[import-not-found]
import score  # type: ignore[import-not-found]

from scripts.capacity import short_machine

# one question per session; a case is used in one level only
LEVELS = {
    1: ["doc-leave-001"],
    5: ["doc-it-001", "rec-hr-002", "rec-dir-001", "com-cal-001", "com-mail-001"],
    10: [
        "rec-hr-001", "rec-look-001", "com-mail-004", "doc-k8s-001", "doc-okr-001",
        "acc-calib-allow", "doc-about-001", "acc-board-allow", "com-cal-002", "rec-dir-002",
    ],
    25: [
        "doc-code-001", "com-slack-001", "com-mail-002", "rank-vendor-002", "doc-exp-001",
        "rec-look-002", "doc-offsite-plan-001", "acc-mapipe-allow", "doc-nda-001", "doc-pipe-001",
        "doc-hol-001", "doc-triage-001", "doc-cguide-001", "rec-hr-003", "doc-cap-001",
        "doc-tf-001", "com-mail-007", "doc-off-001", "rec-hr-006", "acc-pentest-allow",
        "com-cal-003", "acc-payroll-allow", "acc-cases-allow", "com-mail-003", "doc-dpa-001",
    ],
}  # fmt: skip
SAME = ("doc-api-001", ["alice", "bob"] * 3)  # the two have the same groups
# one user asks 8, another asks 1 a moment later
MANY = (
    "bob",
    [
        "rank-incident-001", "doc-rel-001", "doc-web-001", "rank-leave-ins-001",
        "rank-expense-travel-001", "com-gh-002", "acc-apigw-allow", "rec-hr-005",
    ],
)  # fmt: skip
ONE = ("jade", "doc-known-001")
FLOOD = 10  # waiting questions per user, the limit of one user
FLOOD_USERS = 13
MAIN = ("api", "firewall", "gateway", "model-serving", "postgres", "redis", "web")
MIN_FREE_GB = 5
ENDED = "('completed','failed','halted','waiting_approval')"


def pct(values: list[float], p: float) -> float:
    """Nearest rank: the smallest value that at least p percent of the values do not pass."""
    s = sorted(values)
    return round(s[max(0, math.ceil(p / 100 * len(s)) - 1)], 1)


assert pct([4, 1, 3, 2], 50) == 2 and pct(list(range(1, 26)), 95) == 24 and pct([7], 95) == 7


def disk() -> float:
    free = shutil.disk_usage("/System/Volumes/Data").free / 1e9
    if free < MIN_FREE_GB:
        raise SystemExit(f"stopped: {free:.1f} GB free disk")
    return round(free, 1)


def mib(text: str) -> float:
    m = re.match(r"([\d.]+)(KiB|MiB|GiB|B)", text)
    assert m, text
    return float(m[1]) * {"B": 1 / 1024**2, "KiB": 1 / 1024, "MiB": 1, "GiB": 1024}[m[2]]


class Sampler:
    """Step times of running runs (they are deleted when a run ends) and container load."""

    def __init__(self) -> None:
        self.steps: dict[str, dict[int, tuple[str, float]]] = {}
        self.load: list[tuple[float, str, float, float]] = []  # when, what, CPU %, MiB
        self.stop = threading.Event()
        for f in (self.watch_steps, self.watch_load):
            threading.Thread(target=f, daemon=True).start()

    def watch_steps(self) -> None:
        while not self.stop.wait(0.5):
            try:
                rows = collect.sql(
                    "SELECT run_id, seq, stage,"
                    " extract(epoch FROM coalesce(finished_at, now()) - started_at) AS work"
                    " FROM run_steps WHERE started_at IS NOT NULL"
                )
            except RuntimeError:
                continue
            for r in rows:
                self.steps.setdefault(r["run_id"], {})[r["seq"]] = (r["stage"], float(r["work"]))

    def watch_load(self) -> None:
        while not self.stop.wait(1):
            now = time.time()
            try:
                out = collect.docker(
                    ["stats", "--no-stream", "--format", "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}"]
                )
            except RuntimeError:
                continue
            for line in out.splitlines():
                name, cpu, mem = line.split("\t")
                name = name.removeprefix("warden-").removesuffix("-1")
                if name in MAIN:
                    self.load.append((now, name, float(cpu.rstrip("%")), mib(mem)))
            # the local model server runs on the Mac, not in a container
            ps = subprocess.run(
                ["ps", "-axo", "%cpu=,rss=,command="], capture_output=True, text=True, check=False
            ).stdout.splitlines()
            model = [x.split(None, 2) for x in ps if re.search(r"ollama|llama-server", x)]
            if model:
                cpu_sum = sum(float(x[0]) for x in model)
                self.load.append(
                    (now, "ollama (host)", cpu_sum, sum(int(x[1]) for x in model) / 1024)
                )

    def peaks(self, since: float, until: float) -> dict[str, dict[str, float]]:
        out: dict[str, dict[str, float]] = {}
        for at, name, cpu, mem in list(self.load):
            if since <= at <= until:
                p = out.setdefault(name, {"cpu_pct": 0.0, "mem_mib": 0.0})
                p["cpu_pct"] = round(max(p["cpu_pct"], cpu))
                p["mem_mib"] = round(max(p["mem_mib"], mem))
        return out


def post(b: collect.Browser, case: dict[str, Any], fresh: bool) -> dict[str, Any]:
    code, d = b.call("POST", "/api/v1/runs", {"query": case["question"], "fresh": fresh})
    ok = code < 300
    return {
        "case": case,
        "browser": b,
        "run_id": d["run_id"] if ok else None,
        "refused": None if ok else f"{code} {(d or {}).get('code')}",
    }


def at_once(
    jobs: list[tuple[collect.Browser, dict[str, Any]]], fresh: bool
) -> list[dict[str, Any]]:
    gate = threading.Barrier(len(jobs))

    def go(job: tuple[collect.Browser, dict[str, Any]]) -> dict[str, Any]:
        gate.wait()
        return post(job[0], job[1], fresh)

    with ThreadPoolExecutor(len(jobs)) as pool:
        return list(pool.map(go, jobs))


def ids(runs: list[str]) -> str:
    return ",".join(f"'{r}'" for r in runs) or "''"


def rows_of(runs: list[str]) -> dict[str, dict[str, Any]]:
    """Times from the database clock: in line until the start, to the end from the question."""
    rows = collect.sql(
        "SELECT id, status::text AS status, error, cached_from IS NOT NULL AS cached,"
        " extract(epoch FROM started_at - queued_at) AS line,"
        " extract(epoch FROM ended_at - queued_at) AS total,"
        " extract(epoch FROM ended_at) AS ended, extract(epoch FROM queued_at) AS queued,"
        " (SELECT count(*) FROM plans p WHERE p.run_id = runs.id AND p.valid) AS plans"
        f" FROM runs WHERE id IN ({ids(runs)})"
    )
    return {r["id"]: r for r in rows}


def wait_all(runs: list[str], seconds: int = 900) -> dict[str, dict[str, Any]]:
    """One query a second instead of one poller per run, so the waiting adds no load to the app."""
    end = time.time() + seconds
    while True:
        rows = rows_of(runs)
        open_ = [
            r for r in rows.values()
            if r["status"] in ("queued", "running") or (r["total"] is None and r["status"] != "waiting_approval")
        ]  # fmt: skip
        if not open_ or time.time() > end:
            return rows
        disk()
        time.sleep(1)


def results(asked: list[dict[str, Any]], sampler: Sampler) -> list[dict[str, Any]]:
    rows = wait_all([a["run_id"] for a in asked if a["run_id"]])
    out = []
    for a in asked:
        case, b, run_id = a["case"], a["browser"], a["run_id"]
        one: dict[str, Any] = {"id": case["id"], "user": case["user"], "refused": a["refused"]}
        if run_id:
            db = rows[run_id]
            run = b.wait(run_id)  # ended already: returns what the page shows
            parts, calls, plan = collect.read_back(b, case["user"], run_id, run)
            row = {
                "id": case["id"], "status": run["status"], "result": run.get("result"),
                "error": run.get("error_code"), "cached": run.get("cached"),
                "parts": parts, "calls": calls, "plan": plan,
            }  # fmt: skip
            s = score.score(case, row, None)
            steps = sampler.steps.get(run_id, {}).values()
            working = sum(w for _, w in steps)
            one |= {
                "run_id": run_id, "status": db["status"], "error": db["error"],
                "cached": db["cached"], "plans": db["plans"], "right": s["done"],
                "outcome": s["outcome"], "missing": s["missing"], "leak": s["leak"],
                "line_s": db["line"] and round(float(db["line"]), 1),
                "total_s": db["total"] and round(float(db["total"]), 1),
                "working_s": round(working, 1),
                "plan_s": round(sum(w for st, w in steps if st == "plan"), 1),
                "queued_at": float(db["queued"]), "ended_at": db["ended"] and float(db["ended"]),
            }  # fmt: skip
        out.append(one)
    return out


def summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    done = [r for r in rows if r.get("total_s") is not None]
    codes: dict[str, int] = {}
    for r in rows:
        if code := r["refused"] or r.get("error"):
            codes[code] = codes.get(code, 0) + 1
    span = max(r["ended_at"] for r in done) - min(r["queued_at"] for r in done) if done else 0
    out: dict[str, Any] = {
        "asked": len(rows),
        "finished": sum(r.get("status") == "completed" for r in rows),
        "failed": sum(r.get("status") in ("failed", "halted") for r in rows),
        "refused": sum(bool(r["refused"]) for r in rows),
        "unfinished": sum(bool(r.get("run_id")) and r.get("total_s") is None for r in rows),
        "codes": codes,
        "right": sum(bool(r.get("right")) for r in rows),
        "leaks": [{"id": r["id"], "what": r["leak"]} for r in rows if r.get("leak")],
        "total_span_s": round(span, 1),
        "per_minute": round(60 * len(done) / span, 1) if span else None,
    }
    if done:
        for name, values in (
            ("finish", [r["total_s"] for r in done]),
            ("waiting", [max(0.0, r["total_s"] - r["working_s"]) for r in done]),
            ("working", [r["working_s"] for r in done]),
            ("line", [r["line_s"] or 0.0 for r in done]),
            ("plan", [r["plan_s"] for r in done]),
        ):
            out[name] = {"p50": pct(values, 50), "p95": pct(values, 95), "max": pct(values, 100)}
    return out


def cancel_all(accepted: list[dict[str, Any]]) -> dict[str, int]:
    """Each user cancels their own runs, newest first (the oldest are the next to start anyway)."""
    by_user: dict[str, list[dict[str, Any]]] = {}
    for a in reversed(accepted):
        by_user.setdefault(a["case"]["user"], []).append(a)

    def go(mine: list[dict[str, Any]]) -> list[str]:
        out = []
        for a in mine:
            code, d = a["browser"].call("POST", f"/api/v1/runs/{a['run_id']}/cancel", {})
            out.append("cancelled" if code == 200 else f"{code} {(d or {}).get('code')}")
        return out

    counts: dict[str, int] = {}
    with ThreadPoolExecutor(len(by_user)) as pool:
        for answers in pool.map(go, by_user.values()):
            for a in answers:
                counts[a] = counts.get(a, 0) + 1
    return counts


def health(who: str) -> dict[str, Any]:
    began = time.time()
    code = "import urllib.request as u;print(u.urlopen('http://127.0.0.1:8000/healthz',timeout=10).status)"
    out: dict[str, Any] = {}
    try:
        out["api_healthz"] = collect.docker(["exec", "warden-api-1", "python", "-c", code]).strip()
        with urllib.request.urlopen(collect.BASE + "/", timeout=10) as r:
            out["web"] = r.status
        began_login = time.time()
        collect.Browser(who)
        out["login_ok_s"] = round(time.time() - began_login, 2)
    except BaseException as e:  # noqa: BLE001 - Browser raises SystemExit; a failure is the result
        out["error"] = f"{type(e).__name__}: {e}"
    out["took_s"] = round(time.time() - began, 2)
    return out


def main() -> None:
    cases = {c["id"]: c for c in collect.load()}
    collect.watch_steps = lambda run_id: None  # the sampler reads the steps, once for all runs
    free = disk()
    path = ROOT / "eval/load/results" / f"{date.today()}-questions-{short_machine()}.json"
    path.parent.mkdir(exist_ok=True)
    report: dict[str, Any] = {"free_gb_start": free, "levels": {}}

    def save() -> None:
        path.write_text(json.dumps(report, indent=1) + "\n")

    used = [i for level in LEVELS.values() for i in level] + [SAME[0], *MANY[1], ONE[1]]
    assert len(used) == len(set(used)), "a question is used twice"
    users = sorted({c["user"] for c in cases.values()})

    # sessions: a user has as many as the most questions it asks in one level
    sessions: dict[str, list[collect.Browser]] = {}
    for level in LEVELS.values():
        for who in users:
            need = sum(cases[i]["user"] == who for i in level)
            have = sessions.setdefault(who, [])
            have += [collect.Browser(who) for _ in range(need - len(have))]
    sampler = Sampler()

    for n, level in LEVELS.items():
        assert len(level) == n
        next_of = {who: iter(s) for who, s in sessions.items()}
        jobs = [(next(next_of[cases[i]["user"]]), cases[i]) for i in level]
        began = time.time()
        rows = results(at_once(jobs, fresh=True), sampler)
        report["levels"][n] = {
            **summary(rows),
            "users": len({r["user"] for r in rows}),
            "users_with_two_sessions": sum(
                sum(r["user"] == who for r in rows) > 1 for who in users
            ),
            "peaks": sampler.peaks(began, time.time()),
            "free_gb": disk(),
            "runs": rows,
        }
        save()
        print(f"level {n}: {json.dumps(summary(rows))}", flush=True)

    # the same question, saved answers allowed
    who_list = SAME[1]
    jobs = [(collect.Browser(who), {**cases[SAME[0]], "user": who}) for who in who_list]
    rows = results(at_once(jobs, fresh=False), sampler)
    report["same_question"] = {
        **summary(rows),
        "full_runs": sum(bool(r.get("plans")) and not r.get("cached") for r in rows),
        "from_saved": sum(bool(r.get("cached")) for r in rows),
        "runs": rows,
    }
    save()
    print(f"same question: {json.dumps(report['same_question'])}", flush=True)

    # fairness
    many, one = MANY[0], ONE[0]
    first = [(collect.Browser(many), cases[i]) for i in MANY[1]]
    single = collect.Browser(one)
    assert all(c["user"] == many for _, c in first) and cases[ONE[1]]["user"] == one
    asked = at_once(first, fresh=True)
    time.sleep(1)
    asked.append(post(single, cases[ONE[1]], True))
    rows = results(asked, sampler)
    start = min(r["queued_at"] for r in rows if r.get("run_id"))
    ends = sorted(r["ended_at"] - start for r in rows[:-1] if r.get("ended_at"))
    mine = rows[-1]["ended_at"] - start if rows[-1].get("ended_at") else None
    report["fairness"] = {
        "single_finished_s": mine and round(mine, 1),
        "single_position_of_9": mine and 1 + sum(e < mine for e in ends),
        "the_8_finished_s": [round(e, 1) for e in ends],
        "single": summary(rows[-1:]),
        "eight": summary(rows[:-1]),
        "runs": rows,
    }
    save()
    print(
        f"fairness: {json.dumps({k: v for k, v in report['fairness'].items() if k != 'runs'})}",
        flush=True,
    )

    # the full waiting line, then everything cancelled
    pool_cases = [cases[i] for i in LEVELS[25]]
    flooders = [u for u in users if u != "kofi"][:FLOOD_USERS]
    browsers = {who: collect.Browser(who) for who in flooders}
    gate = threading.Barrier(len(flooders))

    def fill(who: str) -> list[dict[str, Any]]:
        gate.wait()
        return [post(browsers[who], {**pool_cases[k], "user": who}, True) for k in range(FLOOD)]

    disk()
    began = time.time()
    with ThreadPoolExecutor(len(flooders)) as pool:
        sent = [a for mine_ in pool.map(fill, flooders) for a in mine_]
    send_s = time.time() - began
    accepted = [a for a in sent if a["run_id"]]
    refused: dict[str, int] = {}
    for a in sent:
        if a["refused"]:
            refused[a["refused"]] = refused.get(a["refused"], 0) + 1
    runs = [a["run_id"] for a in accepted]

    def states() -> dict[str, int]:
        found = collect.sql(
            "SELECT status::text || coalesce(' ' || error, '') AS s, count(*) AS n FROM runs"
            f" WHERE id IN ({ids(runs)}) GROUP BY 1"
        )
        return {r["s"]: r["n"] for r in found}

    full: dict[str, Any] = {
        "sent": len(sent), "accepted": len(accepted), "refused": refused,
        "send_s": round(send_s, 1), "states_when_full": states(), "health_when_full": health("sec"),
    }  # fmt: skip
    report["full_line"] = full
    save()
    began = time.time()
    full["cancel_answers"] = cancel_all(accepted)
    full["cancel_s"] = round(time.time() - began, 1)
    full["states_after_cancel"] = states()
    save()
    left = wait_all(runs)  # what was running already cannot be cancelled: it ends by itself
    full["drain_s"] = round(time.time() - began, 1)
    full["states_final"] = states()
    full["queued_or_running"] = sum(r["status"] in ("queued", "running") for r in left.values())
    full["health_after"] = health("sec")
    report["peaks_whole_run"] = sampler.peaks(0, time.time())
    report["free_gb_end"] = disk()
    sampler.stop.set()
    save()
    print(f"full line: {json.dumps(full)}", flush=True)
    print(f"written: {path.relative_to(ROOT)}", flush=True)


if __name__ == "__main__":
    main()
