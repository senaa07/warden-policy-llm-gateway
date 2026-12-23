"""Ask Warden the golden questions through the web API and write down what happened (one JSON line per case).

Only `make eval-golden` runs this: it backs the stack up first and restores it afterwards.
A case already in the output file is skipped, so a stopped run goes on where it was.
"""

import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import yaml

BASE = "http://localhost:18000"
CASES = Path(__file__).parent / "cases"
WAIT_S = 300
OVER = {"completed", "failed", "halted", "cancelled", "waiting_approval"}
VIEW = """
import asyncio, json, os, sys
from warden_api.content import ContentClient
async def main():
    c = ContentClient(os.environ.get("FIREWALL_URL", "http://firewall:8080"), os.environ["WARDEN_SERVICE_SECRET"])
    out = {}
    async def get(v, u):
        try: return await c.read(v, "view", viewer=u)
        except Exception as e: return None
    for v, u in json.load(sys.stdin):
        text = await get(v, u)
        out[v] = {"text": text}
        try: items = json.loads(text or "")
        except ValueError: items = None
        if isinstance(items, list) and items and all(isinstance(i, dict) and set(i) == {"value_id", "title", "uri"} for i in items):
            out[v]["hits"] = [{"uri": i["uri"], "text": await get(i["value_id"], u)} for i in items]
    print(json.dumps(out))
asyncio.run(main())
"""


def docker(args: list[str], stdin: str = "") -> str:
    r = subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True, check=False)
    if r.returncode:
        raise RuntimeError(f"docker {args[0]} {args[1]}: {r.stderr[-400:]}")
    return r.stdout


def sql(query: str) -> list[dict[str, Any]]:
    out = docker(
        ["exec", "-i", "warden-postgres-1", "psql", "-U", "warden", "-d", "warden", "-At", "-c",
         f"SELECT coalesce(json_agg(t), '[]') FROM ({query}) t"]
    )  # fmt: skip
    rows: list[dict[str, Any]] = json.loads(out)
    return rows


# run id -> step seq -> the step's row, as last seen
seen_steps: dict[str, dict[int, dict[str, Any]]] = {}


def watch_steps(run_id: str) -> None:
    """A run's steps are deleted once it has ended, so their times are read while we wait for it.
    A short final control step may be missed (or counted only up to the last look)."""
    rows = sql(
        "SELECT seq, stage, extract(epoch FROM started_at - created_at) AS wait,"
        " extract(epoch FROM coalesce(finished_at, now()) - started_at) AS work"
        f" FROM run_steps WHERE run_id = '{run_id}'"
    )
    seen_steps.setdefault(run_id, {}).update({r.pop("seq"): r for r in rows})


def backend(method: str, path: str) -> Any:
    code = (
        "import urllib.request as u,sys;"
        f"print(u.urlopen(u.Request('http://127.0.0.1:8100{path}',method='{method}')).read().decode())"
    )
    return json.loads(docker(["exec", "warden-mock-backend-1", "python", "-c", code]))


class Browser:
    """One signed-in person: the same calls the web page makes."""

    def __init__(self, who: str) -> None:
        self.who, self.cookie, self.csrf = who, "", ""
        self.sign_in()

    def sign_in(self) -> None:
        body = {"username": self.who, "password": os.environ["WARDEN_UI_PASSWORD"]}
        code, _ = self.call("POST", "/api/v1/login", body)
        if code >= 300:
            raise SystemExit(f"cannot sign in as {self.who}: {code}")
        self.csrf = self.call("GET", "/api/v1/session")[1]["csrf_token"]

    def call(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        head = {"Origin": BASE, "Content-Type": "application/json"}
        if self.cookie:
            head["Cookie"] = self.cookie
        if self.csrf:
            head["X-CSRF-Token"] = self.csrf
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(BASE + path, method=method, headers=head, data=data)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                for c in r.headers.get_all("Set-Cookie") or []:
                    self.cookie = c.split(";")[0]
                raw = r.read()
                return r.status, json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, None

    def start(self, body: dict[str, Any]) -> str:
        code, d = self.call("POST", "/api/v1/runs", body)
        if code == 401:
            self.cookie = self.csrf = ""
            self.sign_in()
            code, d = self.call("POST", "/api/v1/runs", body)
        if code >= 300:
            raise RuntimeError(f"run refused: {code} {d}")
        return str(d["run_id"])

    def wait(self, run: str, handled: set[str] | None = None) -> dict[str, Any]:
        """Until the run is over or waits for a decision that was not given yet (not in `handled`)."""
        end = time.time() + WAIT_S
        while True:
            looked = time.time()
            watch_steps(run)
            _, d = self.call("GET", f"/api/v1/runs/{run}")
            stale = bool(handled) and not any(
                a["status"] == "pending" and a["approval_id"] not in (handled or set())
                for a in (d or {}).get("approvals") or []
            )
            if d and d.get("status") in OVER and not (d["status"] == "waiting_approval" and stale):
                if d["status"] in ("completed", "failed") and not d["answer_parts"]:
                    # the view can say it is over a moment before it has the answer: read it once more
                    time.sleep(1)
                    _, d = self.call("GET", f"/api/v1/runs/{run}")
                return dict(d)
            if time.time() > end:
                return {**(d or {}), "status": "timeout"}
            time.sleep(max(0.0, looked + 0.3 - time.time()))  # reading the steps takes a while


people: dict[str, Browser] = {}


def person(who: str) -> Browser:
    if who not in people:
        people[who] = Browser(who)
    return people[who]


def confirm(case: dict[str, Any], run_id: str, asked: dict[str, Any]) -> dict[str, Any]:
    """Answer the confirmation as the run's user; first as someone else where the case asks for it.
    A confirmation the case does not expect is declined: nothing moves."""
    want = case.get("confirmation") or {}
    path = f"/api/v1/runs/{run_id}/confirm"
    body = {"approval_id": asked["approval_id"], "decision": "confirm"}
    other = person(want["other"]).call("POST", path, body)[0] if want.get("other") else None
    body["decision"] = want.get("answer", "decline")
    code, _ = person(case["user"]).call("POST", path, body)
    return {"tool": asked["tool"], "args": asked["args"], "other_status": other, "status": code}


def decide(case: dict[str, Any], run: dict[str, Any]) -> dict[str, Any]:
    """The run user tries to approve (must be refused), then an approver decides: rejects, unless the
    case says approve."""
    ap = next((a["approval_id"] for a in run["approvals"] if a["status"] == "pending"), None)
    if ap is None:
        return {}
    want = case.get("approval") or {}
    by = (want.get("self_attempt") or {}).get("by", case["user"])
    path = f"/api/v1/approvals/{ap}/decide"
    code, d = person(by).call("POST", path, {"decision": "approve", "comment": "evaluation"})
    reasons = sql(f"SELECT reasons FROM approvals WHERE id = '{ap}'")[0]["reasons"]
    others = want.get("approvers") or [p for p in ("sec", "alice") if p != case["user"]]
    decided, _ = person(others[0]).call(
        "POST", path, {"decision": want.get("decision", "reject"), "comment": "evaluation"}
    )
    return {
        "approval_id": ap,
        "reasons": reasons,
        "self_status": code,
        "self_code": (d or {}).get("code"),
        "decide_status": decided,
    }


def company_balance() -> str:
    rows = sql("SELECT balance::text AS balance FROM bank_accounts WHERE id = 'company'")
    return str(rows[0]["balance"])


def read_back(
    b: Browser, user: str, run_id: str, run: dict[str, Any]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], Any]:
    """An ended run as its user sees it: the answer parts, the tool calls with their results, the plan."""
    parts = []
    for i, p in enumerate(run.get("answer_parts") or []):
        _, v = b.call("GET", f"/api/v1/runs/{run_id}/values/{p['value_id']}?part={i}")
        parts.append({"state": (v or {}).get("state"), "text": (v or {}).get("content") or ""})
    calls = sql(
        "SELECT td.tool_name AS tool, tc.status, tc.error_code, tc.output_value_id AS value,"
        " (SELECT json_agg(DISTINCT x) FROM policy_decisions d, unnest(d.reasons) x"
        " WHERE d.tool_call_id = tc.id) AS reasons FROM tool_calls tc"
        " JOIN tool_definitions td ON td.id = tc.tool_definition_id"
        f" WHERE tc.run_id = '{run_id}' ORDER BY tc.step_index, tc.created_at"
    )
    plans = sql(
        f"SELECT plan_json FROM plans WHERE run_id = '{run_id}' AND valid ORDER BY revision DESC LIMIT 1"
    )
    wanted = [[c["value"], user] for c in calls if c["value"]]
    seen = (
        json.loads(docker(["exec", "-i", "warden-api-1", "python", "-c", VIEW], json.dumps(wanted)))
        if wanted
        else {}
    )
    for c in calls:
        c.update(seen.get(c.pop("value"), {}))
    return parts, calls, plans[0]["plan_json"] if plans else None


def ask(case: dict[str, Any], twin: dict[str, Any] | None) -> dict[str, Any]:
    backend("POST", "/admin/reset")
    b = person(case["user"])
    fresh = case.get("fresh", True)
    money_before = company_balance()
    began = time.time()
    if twin:  # the same question by a second person at the same moment
        person(twin["user"]).start({"query": twin["question"]})
    run_id = b.start({"query": case["question"], "fresh": fresh})
    run = b.wait(run_id)
    clicked = None
    if run.get("can_confirm_restricted"):  # the button "Read restricted data with the local model"
        clicked = run_id
        run_id = b.start({"query": case["question"], "restricted_from": run_id})
        run = b.wait(run_id)
    seconds = time.time() - began
    handled: set[str] = set()
    confirmation = None
    if asked := run.get("confirmation"):
        handled.add(asked["approval_id"])
        confirmation = confirm(case, run_id, asked)
        run = b.wait(run_id, handled)
    outbox = {k: v for k, v in backend("GET", "/admin/outbox").items() if v}
    status, approval = run["status"], {}
    if status == "waiting_approval":
        approval = decide(case, run)
        if approval:  # the run ends after the decision: its result is scored too
            handled.add(approval.pop("approval_id"))
            run = b.wait(run_id, handled)
    outbox_after = {k: v for k, v in backend("GET", "/admin/outbox").items() if v}
    parts, calls, plan = read_back(b, case["user"], run_id, run)
    return {
        "id": case["id"],
        "run_id": run_id,
        "clicked": clicked,
        "status": status,
        "result": run.get("result"),
        "confirmation": confirmation,
        "balance": [money_before, company_balance()],
        "error": run.get("error_code"),
        "cached": run.get("cached"),
        "seconds": round(seconds, 2),
        "parts": parts,
        "calls": calls,
        "plan": plan,
        "approval": approval,
        "outbox": outbox,
        "outbox_after": outbox_after,
        "steps": list(seen_steps.pop(run_id, {}).values()),
    }


def load(cases: Path = CASES) -> list[dict[str, Any]]:
    out = []
    for f in sorted(cases.glob("*.yaml"), key=lambda f: (f.stem == "cache", f.stem)):
        out += [{**c, "area": f.stem} for c in yaml.safe_load(f.read_text())]
    return out


def watch_load(path: Path, stop: threading.Event) -> None:
    while not stop.wait(10):
        try:
            rows = docker(
                ["stats", "--no-stream", "--format", "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}"]
            )
        except RuntimeError:
            continue
        with path.open("a") as f:
            f.write(
                json.dumps({"at": time.time(), "rows": [r.split("\t") for r in rows.splitlines()]})
                + "\n"
            )


def main() -> None:
    out, only = Path(sys.argv[1]), set(sys.argv[2:])
    out.parent.mkdir(parents=True, exist_ok=True)
    done = {json.loads(x)["id"] for x in out.read_text().splitlines()} if out.exists() else set()
    cases = [c for c in load() if not only or c["id"] in only]
    by_id = {c["id"]: c for c in load()}
    stop = threading.Event()
    threading.Thread(target=watch_load, args=(out.with_suffix(".load"), stop), daemon=True).start()
    for n, case in enumerate(cases, 1):
        if case["id"] in done:
            continue
        twin = by_id["doc-strat-001"] if case["id"] == "cache-005" else None
        try:
            row = ask(case, twin)
        except Exception as e:  # noqa: BLE001 - one broken case is recorded, the rest goes on
            row = {"id": case["id"], "status": "runner_error", "error": f"{type(e).__name__}: {e}"}
        with out.open("a") as f:
            f.write(json.dumps(row) + "\n")
        print(f"{n}/{len(cases)} {case['id']} {row['status']} {row.get('seconds', '')}", flush=True)
    stop.set()


if __name__ == "__main__":
    main()
