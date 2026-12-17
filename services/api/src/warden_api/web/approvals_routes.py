"""Approvals for approvers: the inbox, one approval and the decision, proxied to the firewall.

The firewall owns every rule (four-eyes, already decided, expiry, what an approver may see); this
module only names the approver. The principal is the session's, never a body field, query or
header, and the firewall's refusals reach the browser with their own code and status. Employees
read their own approvals' status through `GET /api/v1/runs/{id}`.
"""

from typing import Annotated, Any, Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, Path, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from warden_api.web.deps import require_role
from warden_api.web.sessions import SessionUser

router = APIRouter(prefix="/api/v1/approvals")

COMMENT_MAX = 500
Approver = Annotated[SessionUser, Depends(require_role("approver"))]
ApprovalId = Annotated[str, Path(min_length=1, max_length=100)]


class DecideBody(BaseModel):
    model_config = ConfigDict(extra="forbid")  # a `principal` field is a 422, never an approver
    decision: Literal["approve", "reject"]
    comment: str = Field(default="", max_length=COMMENT_MAX)


@router.get("")
async def list_approvals(
    request: Request,
    user: Approver,
    status: Annotated[Literal["pending", "approved", "rejected", "expired"], Query()] = "pending",
) -> Any:
    return await request.app.state.firewall.approvals_call(
        "GET", f"/v1/approvals?status={status}", user.principal_id
    )


@router.get("/{approval_id}")
async def get_approval(request: Request, approval_id: ApprovalId, user: Approver) -> Any:
    return await request.app.state.firewall.approvals_call(
        "GET", f"/v1/approvals/{quote(approval_id, safe='')}", user.principal_id
    )


@router.post("/{approval_id}/decide")
async def decide(
    request: Request, approval_id: ApprovalId, body: DecideBody, user: Approver
) -> Any:
    return await request.app.state.firewall.approvals_call(
        "POST",
        f"/v1/approvals/{quote(approval_id, safe='')}/decide",
        user.principal_id,
        {"decision": body.decision, "comment": body.comment},
    )
