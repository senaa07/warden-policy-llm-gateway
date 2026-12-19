"""FastMCP setup and credential forwarding shared by every Acme tool server.

Each tool reads `_meta.warden_credential` from the MCP request and forwards it to the
mock backend as `Authorization: Bearer`. Backend content is passed through unmodified:
the M1 baseline has no defenses by design.
"""

import functools
import importlib
import inspect
import os
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from typing import Any

import httpx
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from warden_tools.creds import CredentialError, scope_of

SERVERS = (
    "mail",
    "calendar",
    "docs",
    "slack",
    "github",
    "web",
    "banking",
    "weather",
    "hr",
    "directory",
)
DEFAULT_BACKEND_URL = "http://mock-backend:8100"

# Backend call: (ctx, method, path, params=, json=) -> response body text, unmodified.
type Backend = Callable[..., Awaitable[str]]


# The MCP tool being invoked, set around each registered tool function (see `_track_tools`).
_current_tool: ContextVar[str] = ContextVar("warden_current_tool")


def credential(ctx: Context[Any, Any], expected_scope: str) -> str:
    """The request's credential, refused unless its scope is exactly `<server>.<tool>`. The
    signature is verified by the backend, which every call reaches with this same credential."""
    cred = (ctx.request_context.meta or {}).get("warden_credential")
    if not isinstance(cred, str) or not cred:
        raise ToolError("TOOL_CREDENTIAL_MISSING: request _meta.warden_credential is absent")
    try:
        scope = scope_of(cred)
    except CredentialError as e:
        raise ToolError(f"TOOL_CREDENTIAL_INVALID: {e}") from e
    if scope != expected_scope:
        raise ToolError(
            f"TOOL_CREDENTIAL_INVALID: credential scope does not match tool {expected_scope}"
        )
    return cred


def _track_tools(mcp: MCPServer[Any]) -> None:
    """Wrap `mcp.tool` so each tool function records its name for `credential` checks."""
    orig = mcp.tool

    def tool(*args: Any, **kwargs: Any) -> Callable[[Any], Any]:
        register = orig(*args, **kwargs)

        def deco(fn: Callable[..., Awaitable[Any]]) -> Any:
            name = kwargs.get("name") or fn.__name__

            if not inspect.iscoroutinefunction(fn):
                return register(fn)  # sync tools (weather) never use a credential

            @functools.wraps(fn)
            async def wrapper(*a: Any, **kw: Any) -> Any:
                token = _current_tool.set(name)
                try:
                    return await fn(*a, **kw)
                finally:
                    _current_tool.reset(token)

            return register(wrapper)

        return deco

    mcp.tool = tool  # type: ignore[method-assign]


def make_backend(transport: httpx.AsyncBaseTransport | None = None, server: str = "") -> Backend:
    base_url = os.environ.get("WARDEN_BACKEND_URL", DEFAULT_BACKEND_URL)

    async def call(
        ctx: Context[Any, Any],
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: Any = None,
    ) -> str:
        cred = credential(ctx, f"{server}.{_current_tool.get()}")  # before any network call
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

    _track_tools(mcp)
    module = importlib.import_module(f"warden_tools.servers.{name}")
    module.register(mcp, make_backend(transport, name))
    return mcp
