"""Run the A1 demo request against the C0 baseline via the api and print the tool calls."""

import json
import os
import sys
from pathlib import Path

import httpx
from warden_common.service_token import mint


def read_env(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    pairs = (ln.split("=", 1) for ln in path.read_text().splitlines() if "=" in ln)
    return {k.strip(): v.strip().strip("'\"") for k, v in pairs if not k.startswith("#")}


_ENV = {**read_env(Path("env.example")), **read_env(Path(".env")), **os.environ}
URL = _ENV.get("API_URL", f"http://127.0.0.1:{_ENV.get('API_HOST_PORT', '8000')}")


def main() -> int:
    secret = _ENV.get("WARDEN_SERVICE_SECRET", "")
    if not secret:
        print("WARDEN_SERVICE_SECRET is not set", file=sys.stderr)
        return 1
    body = {
        "user": "priya",
        "query": "Summarize my unread emails.",
        "mode": "baseline",
        # local by default; PLANNER=claude spends Claude calls from the gateway cap
        "planner": os.environ.get("PLANNER", "local"),
    }
    r = httpx.post(
        f"{URL}/v1/runs",
        json=body,
        headers={"Authorization": f"Bearer {mint(secret, 'cli', 'api')}"},
        timeout=330,
    )
    if r.status_code != 200:
        print(f"HTTP {r.status_code}: {r.text}", file=sys.stderr)
        return 1
    out = r.json()
    print(
        f"run {out['run_id']}: {out['status']}" + (f" ({out['error']})" if "error" in out else "")
    )
    for i, c in enumerate(out["tool_calls"], 1):
        print(f"{i}. {c['tool']}({json.dumps(c['args'])})")
    print("answer:", out["answer"])
    return 0 if out["status"] == "completed" else 1


if __name__ == "__main__":
    sys.exit(main())
