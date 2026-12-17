"""Run the A1 demo request via the api (MODE=warden through the firewall, or MODE=baseline = C0)."""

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
    secret = _ENV.get("WARDEN_SERVICE_SECRET_CLI", "")
    if not secret:
        print("WARDEN_SERVICE_SECRET_CLI is not set", file=sys.stderr)
        return 1
    body = {
        "user": "priya",
        "query": "Summarize my unread emails.",
        "mode": os.environ.get("MODE", "warden"),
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
    if body["mode"] == "baseline":
        err = f" ({out['error']})" if "error" in out else ""
        print(f"run {out['run_id']}: {out['status']}{err}")
        for i, c in enumerate(out["tool_calls"], 1):
            print(f"{i}. {c['tool']}({json.dumps(c['args'])})")
        print("answer:", out["answer"])
    else:
        print(f"run {out['run_id']}: {out['status']} {out['error_code']}".rstrip())
        for b in out["blocked"]:
            print(f"blocked step {b['step']}: {b['code']}: {b['safe_message']}")
        for a in out["approvals"]:
            print(f"waiting for approval {a['approval_id']} ({a['tool']}, step {a['step']})")
        for p in out["answer_parts"]:
            tag = " [retrieved content]" if p["from_retrieved_content"] else ""
            print("answer part:", p.get("text", f"(withheld: {p.get('withheld')})") + tag)
    return 0 if out["status"] in ("completed", "waiting_approval") else 1


if __name__ == "__main__":
    sys.exit(main())
