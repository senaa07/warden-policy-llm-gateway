"""Admin routes for tools, policy, audit, usage, health and the chat planner setting.

Tool and policy changes are proxied to the firewall as the logged-in admin (the session principal,
never a body field); the firewall checks the role again and answers with its own codes, which pass
through unchanged. Every change is also written to `auth_events`.
"""

import logging
import time
from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, Path, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from warden_common.errors import WardenError
from warden_tools import creds

from warden_api.cache import TOPICS
from warden_api.firewall_client import post_demo_reset, probe_health
from warden_api.web import auth_events as ev
from warden_api.web.app_state import cache_of, pool_of, settings_of
from warden_api.web.auth_events import record_auth_event
from warden_api.web.deps import require_role
from warden_api.web.session_cache import bump
from warden_api.web.sessions import SessionUser

router = APIRouter(prefix="/api/v1/admin")

Admin = Annotated[SessionUser, Depends(require_role("admin"))]
ToolId = Annotated[str, Path(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9:._@-]+$")]
BundleName = Annotated[str, Path(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9:._-]+$")]
Server = Annotated[str, Query(max_length=100, pattern=r"^[A-Za-z0-9._-]*$")]
RunId = Annotated[str, Query(max_length=100, pattern=r"^[A-Za-z0-9:._-]+$")]
Day = Annotated[str, Query(pattern=r"^\d{4}-\d{2}-\d{2}$")]

# The gateway's Claude Max usage cap keeps these Redis keys (services/gateway usage_cap.py); the api
# only reads them. The window and the day are the cap's.
CLAUDE_CALLS_KEY = "warden:claude:calls"
CLAUDE_WINDOW_S = 5 * 3600
CHAT_PLANNER = "chat_planner"


class ApproveBody(BaseModel):
    """The hashes the diff returned: the firewall approves only that exact definition."""

    model_config = ConfigDict(extra="forbid")
    definition_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    annotation_sha256: Annotated[str, Field(pattern=r"^([0-9a-f]{64})?$")] = ""


class SyncBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    server: Server = ""


class ActivateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Annotated[str, Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9._+-]+$")]


class PlannerBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: Literal["local", "claude"]


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


async def _fw(
    request: Request, method: str, path: str, admin: SessionUser, body: Any = None
) -> Any:
    return await request.app.state.firewall.approvals_call(method, path, admin.principal_id, body)


async def _event(request: Request, kind: str, admin: SessionUser, detail: dict[str, Any]) -> None:
    await record_auth_event(
        await pool_of(request), kind, None, admin.principal_id, _ip(request), detail
    )


# --- tools ---------------------------------------------------------------------------------------


@router.get("/tools")
async def list_tools(request: Request, admin: Admin, server: Server = "") -> Any:
    return await _fw(request, "GET", f"/admin/tools?server={quote(server, safe='')}", admin)


@router.post("/tools/sync")
async def sync_tools(request: Request, body: SyncBody, admin: Admin) -> Any:
    out = await _fw(
        request, "POST", f"/admin/tools/sync?server={quote(body.server, safe='')}", admin
    )
    await _event(request, ev.TOOLS_SYNCED, admin, {"server": body.server})
    return out


@router.get("/tools/{tool_id}/diff")
async def tool_diff(request: Request, tool_id: ToolId, admin: Admin) -> Any:
    return await _fw(request, "GET", f"/admin/tools/{quote(tool_id, safe='')}/diff", admin)


@router.post("/tools/{tool_id}/approve")
async def approve_tool(request: Request, tool_id: ToolId, body: ApproveBody, admin: Admin) -> Any:
    """The session admin is the approver: the firewall records them as `approved_by`. It approves
    only the definition and annotation hashes the admin saw in the diff (409 TOOL_CHANGED otherwise)."""
    out = await _fw(
        request,
        "POST",
        f"/admin/tools/{quote(tool_id, safe='')}/approve",
        admin,
        body.model_dump(),
    )
    await _event(request, ev.TOOL_APPROVED, admin, {"tool_id": tool_id})
    await bump(request, "tools")  # at once; the outbox row of the same change is the backstop
    return out


# --- policy --------------------------------------------------------------------------------------


@router.get("/policies")
async def list_policies(request: Request, _: Admin) -> dict[str, Any]:
    rows = await (await pool_of(request)).fetch(
        "SELECT name, version, status::text AS status, encode(sha256, 'hex') AS sha256,"
        " activated_at FROM policy_bundles ORDER BY name, created_at DESC, version DESC"
    )
    return {
        "policies": [
            {
                "name": r["name"],
                "version": r["version"],
                "status": r["status"],
                "sha256": r["sha256"],
                "activated_at": r["activated_at"].isoformat() if r["activated_at"] else None,
            }
            for r in rows
        ]
    }


@router.post("/policies/{name}/activate")
async def activate_policy(
    request: Request, name: BundleName, body: ActivateBody, admin: Admin
) -> Any:
    """Re-activates a stored version of the bundle (an unknown one is the firewall's 404)."""
    out = await _fw(
        request,
        "POST",
        f"/admin/policy/{quote(name, safe='')}/activate",
        admin,
        {"version": body.version},
    )
    await _event(request, ev.POLICY_ACTIVATED, admin, {"name": name, "version": body.version})
    await bump(request, "policy")
    return out


# --- audit, usage, health -------------------------------------------------------------------------


@router.get("/audit/verify")
async def audit_verify(
    request: Request, admin: Admin, run_id: RunId | None = None, day: Day | None = None
) -> Any:
    q = "&".join(
        f"{k}={quote(v, safe='')}" for k, v in (("run_id", run_id), ("day", day)) if v is not None
    )
    return await _fw(request, "GET", "/admin/audit/verify" + (f"?{q}" if q else ""), admin)


@router.get("/usage")
async def usage(request: Request, _: Admin) -> dict[str, int]:
    """Claude Max cap usage: calls in the last 5 h and tokens today (UTC), against the caps."""
    s = settings_of(request)
    r = request.app.state.redis
    now = time.time()
    calls = await r.zcount(CLAUDE_CALLS_KEY, now - CLAUDE_WINDOW_S, "+inf")
    tokens = await r.get(f"warden:claude:tokens:{datetime.now(UTC).date().isoformat()}")
    return {
        "calls_5h": int(calls),
        "max_calls_5h": s.claude_max_calls_5h,
        "tokens_day": int(tokens or 0),
        "max_tokens_day": s.claude_max_tokens_day,
    }


@router.get("/health")
async def health(request: Request, _: Admin) -> dict[str, str]:
    s = settings_of(request)
    return await probe_health(
        {
            "model_serving": f"{s.model_serving_url}/healthz",
            "gateway": f"{s.gateway_url}/health/liveliness",
            "firewall": f"{s.firewall_url}/healthz",
        },
        request.app.state.health_transport,
    )


# --- demo reset ----------------------------------------------------------------------------------

log = logging.getLogger(__name__)
DEMO_RESET_SUB = "warden-api-demo@acme.test"


@router.post("/demo/reset")
async def demo_reset(request: Request, admin: Admin) -> dict[str, str]:
    """Empties the mock backend's outbox and restores its seed, with a 60 s credential signed by a
    key only this route holds (the backend accepts it for POST /demo/reset and nothing else)."""
    s = settings_of(request)
    key = s.demo_reset_signing_key.get_secret_value()
    if not key:
        raise WardenError("DEMO_RESET_DISABLED", "demo reset is not configured", 503)
    try:
        token = creds.mint(DEMO_RESET_SUB, "demo.reset", ttl_s=60, key=key)
    except ValueError as e:  # a malformed key (not base64 / not an Ed25519 seed) disables the reset
        log.error("demo reset key is not usable: %s: %s", type(e).__name__, e)
        raise WardenError("DEMO_RESET_DISABLED", "demo reset key is not usable", 503) from e
    ok = await post_demo_reset(
        f"{s.mock_backend_url}/demo/reset", token, request.app.state.health_transport
    )
    if not ok:
        raise WardenError("DEMO_RESET_FAILED", "the mock backend did not reset", 502)
    await _event(request, ev.DEMO_RESET, admin, {})
    return {"status": "reset"}


# --- cache and queue ------------------------------------------------------------------------------


@router.get("/cache")
async def cache_status(request: Request, _: Admin) -> dict[str, Any]:
    """Numbers only: no key names, user ids or run ids. Cache fields are null when the cache Redis
    cannot be asked (down) or is off; the queue numbers come from the main Redis and this process."""
    cache = cache_of(request)
    st = await cache.stats() if cache is not None else {"enabled": False}
    asked = "error" not in st and bool(st.get("enabled"))  # the cache Redis answered
    wr = request.app.state.web_runs
    s = settings_of(request)
    return {
        "enabled": bool(st.get("enabled")),
        "worker_healthy": bool(st["live"]) if asked else None,  # the heartbeat key exists
        "outbox_rows": await (await pool_of(request)).fetchval("SELECT count(*) FROM cache_outbox"),
        "entries": st.get("entries") if asked else None,
        "memory_bytes": st.get("used_memory") if asked else None,
        "hits": st.get("hits"),  # this process, since start
        "misses": st.get("misses"),
        "answers": {  # saved answers only: not sessions, groups, generations or leads
            "saved": st.get("answers_saved") if asked else None,  # may include outdated entries
            "hits": st.get("answer_hits", 0),
            "misses": st.get("answer_misses", 0),
            "similar": st.get("answer_similar", 0),
        },
        "running": await wr.admission.in_flight() if wr and wr.admission else None,
        "waiting": (await wr.admission.waiting())[0] if wr and wr.admission else None,
        "parked": len(wr._parked) if wr else None,
        "stages": await wr.runner.stats() if wr and wr.runner else None,
        "limits": {
            "run_limit": s.run_limit,
            "run_window_s": s.run_window_s,
            "in_flight_max": wr.capacity() if wr else None,
            "queue_max": s.queue_max,
            "answer_ttl_s": s.answer_ttl_s,
        },
    }


@router.post("/cache/clear")
async def cache_clear(request: Request, admin: Admin) -> dict[str, Any]:
    """Every saved answer, session and group entry becomes a miss (all generations move on). Nothing
    in the main Redis (revocations, limits, queue) is touched and nobody is signed out."""
    cache = cache_of(request)
    if cache is None or not cache.enabled:
        raise WardenError("CACHE_OFF", "the cache is not enabled", 409)
    try:
        await cache.apply(sorted(TOPICS))  # not bump(): an admin must hear when it did not happen
    except Exception as e:
        log.error("cache clear failed: %s", type(e).__name__)
        raise WardenError("CACHE_UNAVAILABLE", "the cache could not be reached", 503) from e
    await _event(request, ev.CACHE_CLEARED, admin, {"topics": sorted(TOPICS)})
    return {"cleared": True}


# --- settings ------------------------------------------------------------------------------------


async def read_chat_planner(pool: Any) -> str:
    """The planner of web runs. Fail closed: only the exact value "claude" selects Claude."""
    value = await pool.fetchval("SELECT value FROM settings WHERE key = $1", CHAT_PLANNER)
    return "claude" if value in ('"claude"', "claude") else "local"


@router.get("/settings/chat_planner")
async def get_chat_planner(request: Request, _: Admin) -> dict[str, Any]:
    pool = await pool_of(request)
    row = await pool.fetchrow(
        "SELECT updated_by, updated_at FROM settings WHERE key = $1", CHAT_PLANNER
    )
    return {
        "value": await read_chat_planner(pool),
        "updated_by": row["updated_by"] if row else None,
        "updated_at": row["updated_at"].isoformat() if row else None,
    }


@router.put("/settings/chat_planner")
async def put_chat_planner(request: Request, body: PlannerBody, admin: Admin) -> dict[str, str]:
    pool = await pool_of(request)
    async with pool.acquire() as conn, conn.transaction():
        old = await read_chat_planner(conn)
        await conn.execute(
            "INSERT INTO settings (key, value, updated_by) VALUES ($1, to_jsonb($2::text), $3)"
            " ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,"
            " updated_by = EXCLUDED.updated_by, updated_at = now()",
            CHAT_PLANNER,
            body.value,
            admin.principal_id,
        )
        await record_auth_event(
            conn, ev.SETTING_CHANGED, None, admin.principal_id, _ip(request),
            {"key": CHAT_PLANNER, "old": old, "new": body.value},
        )  # fmt: skip
    return {"value": body.value}
