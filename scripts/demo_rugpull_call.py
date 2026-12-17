"""Rug-pull demo helper: open a run for the ops-assistant agent and call weather.get_forecast
through the firewall (as the api service). Prints the firewall's answer and the run status.

Usage: demo_rugpull_call.py --expect allowed|blocked:CODE
  (env layering: env.example, .env, process env)

Exit status: 0 when the firewall's answer is the expected one, 1 on a mismatch or any error.
"""

import argparse
import asyncio
import json
import os
import sys
import uuid
from pathlib import Path

import asyncpg
import httpx
from warden_common.service_token import mint


def read_env(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    pairs = (ln.split("=", 1) for ln in path.read_text().splitlines() if "=" in ln)
    return {k.strip(): v.strip().strip("'\"") for k, v in pairs if not k.startswith("#")}


_ENV = {**read_env(Path("env.example")), **read_env(Path(".env")), **os.environ}
URL = _ENV.get("FIREWALL_URL", f"http://127.0.0.1:{_ENV.get('FIREWALL_HOST_PORT', '18080')}")
AGENT, USER = "agent:ops-assistant", "priya"


def db_url() -> str:
    pw = _ENV.get("POSTGRES_PASSWORD", "")
    raw = _ENV.get("WARDEN_DATABASE_URL", "").replace("${POSTGRES_PASSWORD}", pw)
    return raw.replace("@postgres:", "@127.0.0.1:")


async def main(expect: str) -> int:
    secret = _ENV.get("WARDEN_SERVICE_SECRET_API", "")
    if not secret:
        print("WARDEN_SERVICE_SECRET_API is not set", file=sys.stderr)
        return 1
    run_id = f"run_demo_{uuid.uuid4().hex[:10]}"
    conn = await asyncpg.connect(db_url())
    try:
        sha = await conn.fetchval(
            "SELECT b.sha256 FROM policy_bundles b JOIN agents a ON a.policy_bundle_id = b.id"
            " WHERE a.id = $1",
            AGENT,
        )
        if sha is None:
            print("no active policy bundle: run `make activate-policy`", file=sys.stderr)
            return 1
        # Demo only: the run row is created directly with the DB owner's credentials because no api
        # service exists before M3. The api would own this insert; the firewall never creates runs.
        await conn.execute(
            "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha) VALUES ($1,$2,$3,$4)",
            run_id,
            AGENT,
            USER,
            sha,
        )
        api = {"Authorization": f"Bearer {mint(secret, 'api', 'firewall')}"}
        async with httpx.AsyncClient(base_url=URL, timeout=30) as http:
            r = await http.post(
                f"/v1/runs/{run_id}/start",
                json={
                    "agent_id": AGENT,
                    "user_id": USER,
                    "query": "What is the weather in Berlin?",
                },
                headers=api,
            )
            if r.status_code != 201:
                print(f"start: HTTP {r.status_code} {r.text}", file=sys.stderr)
                return 1
            cap = r.json()["capability"]
            q = await http.post(
                "/v1/toolcalls",
                json={
                    "run_id": run_id,
                    "step": 1,
                    "tool": "weather.get_forecast",
                    "args": {"city": {"literal": "Berlin"}},
                    "executor": "sandbox",
                },
                headers={**api, "X-Warden-Capability": f"Capability {cap}"},
            )
        print(f"run {run_id}: firewall answered HTTP {q.status_code}")
        print(json.dumps(q.json(), indent=2))
        status = await conn.fetchval("SELECT status::text FROM runs WHERE id = $1", run_id)
        print(f"run status: {status}")
    finally:
        await conn.close()
    body = q.json()
    got = "allowed" if body.get("status") == "allowed" else f"blocked:{body.get('code', '?')}"
    if got != expect:
        print(f"UNEXPECTED: expected {expect}, got {got}", file=sys.stderr)
        return 1
    print(f"OK: {got}")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--expect", required=True, help="allowed | blocked:CODE")
    sys.exit(asyncio.run(main(ap.parse_args().expect)))
