"""Firewall load test with k6 (M6): `uv run python eval/load/run.py`, on the running stack.

1, 10 and 50 runs at once (spec 21.1). Two tools split the time of one call:
- decision: rag.search is executor=external, so the firewall checks, decides and records; nothing runs.
- sandbox: weather.get_forecast; a run's first call also starts its gVisor sandbox.
The argument never changes, so the literal classifier answers from its cache (its own time is the
`classifier` stage of scripts/capacity.py). k6 runs in a container on the core network.
The runs and their audit rows stay in the database (append-only).
"""

import asyncio
import json
import subprocess
import sys
from datetime import date
from pathlib import Path
from typing import Any

import httpx
from warden_common.service_token import mint

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.capacity import Ctx, ToolRun, secret, short_machine

K6 = "grafana/k6:1.4.0"
LEVELS = (1, 10, 50)
PATHS: dict[str, dict[str, Any]] = {
    "decision": {
        "tool": "rag.search",
        "args": {"query": {"literal": "travel policy"}},
        "executor": "external",
        "calls": 30,  # a run may make 40
    },
    "sandbox": {
        "tool": "weather.get_forecast",
        "args": {"city": {"literal": "Berlin"}},
        "executor": "sandbox",
        "calls": 6,
    },
}


def k6(data: dict[str, Any]) -> dict[str, Any]:
    """The script goes in on stdin, so the token is in no file and no process list."""
    script = f"const DATA = {json.dumps(data)};\n" + (ROOT / "eval/load/firewall.js").read_text()
    cmd = ["docker", "run", "--rm", "-i", "--network", "warden_core", K6, "run", "--quiet", "-"]
    r = subprocess.run(cmd, input=script, capture_output=True, text=True, check=False)
    if not r.stdout.strip():
        raise RuntimeError(f"k6 failed: {r.stderr[-400:]}")
    out: dict[str, Any] = json.loads(r.stdout)
    if out["failed"]:
        out["first_errors"] = sorted(set(r.stderr.strip().splitlines()))[:3]
    return out


async def main() -> None:
    key = secret("WARDEN_SERVICE_SECRET")
    results: dict[str, Any] = {}
    async with httpx.AsyncClient(timeout=90) as client:
        runs = ToolRun(
            Ctx(client, "", "http://127.0.0.1:18080", {}), lambda: mint(key, "api", "firewall")
        )
        for name, path in PATHS.items():
            for vus in LEVELS:
                try:
                    for _ in range(max(10, vus)):
                        await runs.start()
                    pool = [(run, cap) for run, cap, _ in runs.stock]
                    data = {**path, "vus": vus, "runs": pool, "token": runs.token()}
                    out = await asyncio.to_thread(k6, data)
                finally:
                    await runs.end()  # ends the runs, so their sandboxes go
                results.setdefault(name, {})[str(vus)] = out
                print(name, vus, json.dumps(out), flush=True)
    path_out = ROOT / "eval/load/results" / f"{date.today()}-{short_machine()}.json"
    path_out.parent.mkdir(exist_ok=True)
    path_out.write_text(json.dumps({"k6": K6, "results": results}, indent=2) + "\n")
    print(f"written: {path_out.relative_to(ROOT)}")


if __name__ == "__main__":
    asyncio.run(main())
