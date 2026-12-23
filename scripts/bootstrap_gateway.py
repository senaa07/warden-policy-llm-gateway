#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["httpx>=0.28"]
# ///
"""Create per-role LiteLLM virtual keys (idempotent) and write them to a local env file.

Keys whose alias already exists are NOT regenerated (LiteLLM only reveals a key at creation);
if the local file lost one, delete the key in LiteLLM and re-run. Output file: `.env.local`,
or `gateway-keys.local` if `.env.local` cannot be written. Both are gitignored.
"""

import os
import sys
from pathlib import Path

import httpx


def read_env(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    pairs = (ln.split("=", 1) for ln in path.read_text().splitlines() if "=" in ln)
    return {k.strip(): v.strip() for k, v in pairs if not k.startswith("#")}


# Same layering as the Makefile: env.example, then .env; real process env wins over both.
_ENV = {**read_env(Path("env.example")), **read_env(Path(".env")), **os.environ}
GATEWAY_URL = _ENV.get("GATEWAY_URL", f"http://127.0.0.1:{_ENV.get('GATEWAY_HOST_PORT', '4000')}")
MASTER_KEY = _ENV.get("LITELLM_MASTER_KEY", "sk-warden-dev-master")
ROLES: dict[str, list[str]] = {
    "planner": ["planner", "planner-local"],  # planner-local is the fallback
    "planner-local": ["planner-local"],
    "extractor": ["extractor"],
    "embedder": ["embedder"],
    "classifier": ["classifier"],  # the firewall's planner-literal classifier (local model only)
    "topic": ["topic"],  # is the question on topic (local model only)
    "judge": ["judge"],
    "baseline": ["baseline"],
}


def write_keys(out: Path, keys: dict[str, str]) -> None:
    out.write_text("".join(f"{k}={v}\n" for k, v in sorted(keys.items())))


def main() -> int:
    headers = {"Authorization": f"Bearer {MASTER_KEY}"}
    out = Path(os.environ.get("WARDEN_KEYS_FILE", ".env.local"))
    fallback = Path("gateway-keys.local")
    existing = read_env(fallback) | read_env(out)  # keys may live in either file
    try:
        out.touch()
    except OSError:
        out = fallback
    with httpx.Client(base_url=GATEWAY_URL, headers=headers, timeout=30) as c:
        listed = c.get("/key/list", params={"return_full_object": "true", "size": 100})
        listed.raise_for_status()
        aliases = {k.get("key_alias") for k in listed.json().get("keys", []) if isinstance(k, dict)}
        for role, models in ROLES.items():
            var = "LITELLM_KEY_" + role.upper().replace("-", "_")
            if var in existing and role in aliases:
                print(f"{role}: exists")
                continue
            if role in aliases:
                print(f"{role}: key exists in LiteLLM but not in {out}; delete it and re-run")
                return 1
            r = c.post("/key/generate", json={"key_alias": role, "models": models})
            r.raise_for_status()
            existing[var] = r.json()["key"]
            write_keys(out, existing)  # persist now: LiteLLM reveals a key only once
            print(f"{role}: created")
    write_keys(out, existing)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
