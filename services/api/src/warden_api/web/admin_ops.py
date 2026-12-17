"""Admin routes for agents (list, kill switch, restore) and the security and auth event logs.

Revoke and restore are proxied to the firewall as the logged-in admin (the session principal, never
a body field); the firewall checks the role again and records its own security event.
"""

import json
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Path, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from warden_api.web import auth_events as ev
from warden_api.web.app_state import pool_of
from warden_api.web.auth_events import record_auth_event
from warden_api.web.deps import require_role
from warden_api.web.sessions import SessionUser

router = APIRouter(prefix="/api/v1/admin")

REASON_MAX = 500
Admin = Annotated[SessionUser, Depends(require_role("admin"))]
AgentId = Annotated[str, Path(min_length=1, max_length=100)]
Limit = Annotated[int, Query(ge=1, le=200)]
Before = Annotated[int | None, Query(ge=1)]


class ReasonBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=1, max_length=REASON_MAX, pattern=r"\S")


def _json(raw: object) -> Any:
    return json.loads(raw) if isinstance(raw, str) else raw


@router.get("/agents")
async def list_agents(request: Request, _: Admin) -> dict[str, Any]:
    rows = await (await pool_of(request)).fetch(
        "SELECT id, owner_id, purpose, policy_bundle_id, suspended_at FROM agents ORDER BY id"
    )
    return {
        "agents": [
            {
                "id": r["id"],
                "owner_id": r["owner_id"],
                "purpose": r["purpose"],
                "policy_bundle_id": r["policy_bundle_id"],
                "suspended_at": r["suspended_at"].isoformat() if r["suspended_at"] else None,
            }
            for r in rows
        ]
    }


async def _agent_call(
    request: Request, agent_id: str, action: str, body: ReasonBody, admin: SessionUser, kind: str
) -> Any:
    out = await request.app.state.firewall.approvals_call(
        "POST",
        f"/admin/agents/{quote(agent_id, safe='')}/{action}",
        admin.principal_id,
        {"reason": body.reason.strip()},
    )
    await record_auth_event(
        await pool_of(request),
        kind,
        None,
        admin.principal_id,
        request.client.host if request.client else "unknown",
        {"agent_id": agent_id, "reason": body.reason.strip()},
    )
    return out


@router.post("/agents/{agent_id}/revoke")
async def revoke_agent(request: Request, agent_id: AgentId, body: ReasonBody, admin: Admin) -> Any:
    return await _agent_call(request, agent_id, "revoke", body, admin, ev.AGENT_REVOKED)


@router.post("/agents/{agent_id}/restore")
async def restore_agent(request: Request, agent_id: AgentId, body: ReasonBody, admin: Admin) -> Any:
    return await _agent_call(request, agent_id, "restore", body, admin, ev.AGENT_RESTORED)


@router.get("/security-events")
async def security_events(
    request: Request, _: Admin, limit: Limit = 50, before: Before = None
) -> dict[str, Any]:
    rows = await (await pool_of(request)).fetch(
        "SELECT id, kind, severity, run_id, details, status, created_at FROM security_events"
        " WHERE ($1::bigint IS NULL OR id < $1) ORDER BY id DESC LIMIT $2",
        before,
        limit,
    )
    return {
        "events": [
            {
                "id": r["id"],
                "kind": r["kind"],
                "severity": r["severity"],
                "run_id": r["run_id"],
                "details": _json(r["details"]),
                "status": r["status"],
                "at": r["created_at"].isoformat(),
            }
            for r in rows
        ]
    }


@router.get("/auth-events")
async def auth_events(
    request: Request, _: Admin, limit: Limit = 50, before: Before = None
) -> dict[str, Any]:
    rows = await (await pool_of(request)).fetch(
        "SELECT id, at, kind, principal_id, actor_id, ip, detail FROM auth_events"
        " WHERE ($1::bigint IS NULL OR id < $1) ORDER BY id DESC LIMIT $2",
        before,
        limit,
    )
    return {
        "events": [
            {
                "id": r["id"],
                "at": r["at"].isoformat(),
                "kind": r["kind"],
                "principal_id": r["principal_id"],
                "actor_id": r["actor_id"],
                "ip": r["ip"],
                "detail": _json(r["detail"]),
            }
            for r in rows
        ]
    }
