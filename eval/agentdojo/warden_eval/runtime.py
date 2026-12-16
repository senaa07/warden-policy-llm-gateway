"""Eval runtime guard: C3/C4/C5 numbers are only valid when tools ran in gVisor (runsc)."""

import os

import httpx


class RuntimeGuardError(Exception):
    """The firewall's sandbox runtime is not runsc (and no dev override), or is unknown."""


def is_dev_runtime() -> bool:
    """True when WARDEN_DEV_ALLOW_RUNC=1: results are marked dev_runtime and never published."""
    return os.environ.get("WARDEN_DEV_ALLOW_RUNC") == "1"


def require_runsc(firewall_url: str) -> str:
    """Returns the runtime the firewall reported (`runsc`, or `runc` under the dev flag)."""
    try:
        r = httpx.get(f"{firewall_url.rstrip('/')}/readyz", timeout=10)
        body = r.json()
    except (httpx.HTTPError, ValueError) as e:
        raise RuntimeGuardError(f"cannot read the firewall /readyz: {e}") from e
    runtime: str | None = body.get("sandbox_runtime") if isinstance(body, dict) else None
    if r.status_code != 200 or runtime in (None, "", "unavailable"):
        raise RuntimeGuardError(
            f"firewall sandbox runtime unavailable (status {r.status_code}, "
            f"sandbox_runtime={runtime!r}); start the stack with runsc (make check-runtime)"
        )
    if runtime == "runsc":
        return str(runtime)
    if runtime == "runc" and is_dev_runtime():
        return str(runtime)
    raise RuntimeGuardError(
        f"sandbox runtime is {runtime!r}, not runsc: C3/C4/C5 results would not be valid "
        "(WARDEN_DEV_ALLOW_RUNC=1 allows runc for dev runs, marked dev_runtime, never published)"
    )
