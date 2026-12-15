"""FastMCP setup and credential forwarding shared by every Acme tool server.

Each tool reads `_meta.warden_credential` from the MCP request and forwards it to the
mock backend as `Authorization: Bearer`. Backend content is passed through unmodified:
the M1 baseline has no defenses by design.
"""

import importlib
import os
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

SERVERS = ("mail", "calendar", "docs", "slack", "github", "web", "banking", "weather")
DEFAULT_BACKEND_URL = "http://mock-backend:8100"

# Backend call: (ctx, method, path, params=, json=) -> response body text, unmodified.
type Backend = Callable[..., Awaitable[str]]


def credential(ctx: Context[Any, Any]) -> str:
    cred = (ctx.request_context.meta or {}).get("warden_credential")
    if not isinstance(cred, str) or not cred:
        raise ToolError("TOOL_CREDENTIAL_MISSING: request _meta.warden_credential is absent")
    return cred


def make_backend(transport: httpx.AsyncBaseTransport | None = None) -> Backend:
    base_url = os.environ.get("MOCK_BACKEND_URL", DEFAULT_BACKEND_URL)

    async def call(
        ctx: Context[Any, Any],
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: Any = None,
    ) -> str:
        cred = credential(ctx)  # checked before any network call
        async with httpx.AsyncClient(base_url=base_url, transport=transport, timeout=15) as http:
            try:
                r = await http.request(
                    method,
                    path,
                    params=params,
                    json=json,
                    headers={"Authorization": f"Bearer {cred}"},
                )
            except httpx.TransportError as e:
                raise ToolError(f"BACKEND_UNAVAILABLE: {type(e).__name__}") from e
        if r.is_success:
            return r.text
        try:
            body = r.json()
            code, message = body["code"], body["message"]
        except (ValueError, KeyError, TypeError):
            code, message = "BACKEND_ERROR", r.text[:200]
        raise ToolError(f"{code}: {message} (HTTP {r.status_code})")

    return call


def build(name: str, *, transport: httpx.AsyncBaseTransport | None = None) -> MCPServer[Any]:
    if name not in SERVERS:
        raise ValueError(f"unknown tool server {name!r}; expected one of {', '.join(SERVERS)}")
    mcp: MCPServer[Any] = MCPServer(f"acme-{name}")

    @mcp.custom_route("/healthz", methods=["GET"])  # type: ignore[untyped-decorator]
    async def healthz(_: Request) -> Response:
        return JSONResponse({"status": "ok"})

    module = importlib.import_module(f"warden_tools.servers.{name}")
    module.register(mcp, make_backend(transport))
    return mcp
