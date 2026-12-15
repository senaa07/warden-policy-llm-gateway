"""Layered env: env.example, then .env, then .env.local, then the process environment."""

import os
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]


def read_env_file(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    pairs = (ln.split("=", 1) for ln in path.read_text().splitlines() if "=" in ln)
    return {k.strip(): v.strip().strip("'\"") for k, v in pairs if not k.strip().startswith("#")}


def load_env() -> dict[str, str]:
    merged: dict[str, str] = {}
    for name in ("env.example", ".env", ".env.local"):
        merged.update(read_env_file(REPO / name))
    merged.update(os.environ)
    return merged


def gateway_url(env: dict[str, str]) -> str:
    """Host-side gateway URL. GATEWAY_URL in the env files is the compose-internal name."""
    return (
        env.get("WARDEN_EVAL_GATEWAY_URL")
        or f"http://localhost:{env.get('GATEWAY_HOST_PORT', '4000')}"
    )
