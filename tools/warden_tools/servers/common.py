"""FastMCP setup and credential forwarding shared by every Acme tool server.

Each tool reads `_meta.warden_credential` from the MCP request and forwards it to the
mock backend as `Authorization: Bearer`. Backend content is passed through unmodified:
the M1 baseline has no defenses by design.
"""

import functools
import importlib
import inspect
import logging
import os
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from typing import Any
from urllib.parse import quote

import httpx
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError, UnexpectedToolError
from pydantic import ValidationError
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from warden_common.codes import REASONS

from warden_tools.creds import CredentialError, scope_of

SERVERS = (
    "mail",
    "calendar",
    "slack",
    "github",
    "banking",
    "weather",
    "hr",
    "directory",
)
DEFAULT_BACKEND_URL = "http://mock-backend:8100"
log = logging.getLogger(__name__)

# Backend call: (ctx, method, path, params=, json=) -> response body text, unmodified.
type Backend = Callable[..., Awaitable[str]]


# The backend's own error codes that are passed on, as the shared reason (docs/result-codes.md). It
# sets each of them before anything is changed. Every other answer is BACKEND_ERROR.
BACKEND_REASONS = {
    "NOT_FOUND": "NOT_FOUND",
    "INVALID_REQUEST": "INVALID_ARGUMENT",
    "TOOL_CREDENTIAL_INVALID": "TOOL_CREDENTIAL_INVALID",
    "INSUFFICIENT_FUNDS": "INSUFFICIENT_FUNDS",
    "AMOUNT_INVALID": "AMOUNT_INVALID",
    "CURRENCY_NOT_SUPPORTED": "CURRENCY_NOT_SUPPORTED",
    "IDEMPOTENCY_CONFLICT": "IDEMPOTENCY_CONFLICT",
    "BANK_UNAVAILABLE": "BANK_UNAVAILABLE",
}


def tool_error(reason: str, message: str) -> ToolError:
    """The one way a tool reports a failure: `REASON: message`, with a reason of the shared list."""
    if reason not in REASONS:
        raise ValueError(f"{reason!r} is not a reason in warden_common/codes.json")
    return ToolError(f"{reason}: {message}")


def segment(value: str, name: str) -> str:
    """`value` percent-encoded as exactly one path segment of a backend URL."""
    if value in ("", ".", ".."):
        raise tool_error("INVALID_ARGUMENT", f"{name} is not valid")
    return quote(value, safe="")


class ToolServer(MCPServer[Any]):
    """The SDK puts "Error executing tool <name>: " before every error; here the reason comes first."""

    async def call_tool(self, name: str, *args: Any, **kwargs: Any) -> Any:
        try:
            return await super().call_tool(name, *args, **kwargs)
        except UnexpectedToolError as e:  # a bug: the SDK logs the traceback of the cause
            text = str(tool_error("TOOL_ERROR", "the tool failed unexpectedly"))
            raise UnexpectedToolError(text) from e.__cause__
        except ToolError as e:
            cause = e.__cause__
            if isinstance(cause, ValidationError):  # arguments that do not fit the schema
                fields = sorted({".".join(map(str, err["loc"])) for err in cause.errors()})
                text = f"wrong or missing arguments: {', '.join(fields)}"
                raise tool_error("INVALID_ARGUMENT", text) from cause
            if isinstance(cause, ToolError):  # made by tool_error
                raise cause from cause.__cause__
            if cause is None:  # the only error the SDK raises itself, without a cause
                raise tool_error("UNKNOWN_TOOL", "this server has no such tool") from e
            raise


# The MCP tool being invoked, set around each registered tool function (see `_track_tools`).
_current_tool: ContextVar[str] = ContextVar("warden_current_tool")


def credential(ctx: Context[Any, Any], expected_scope: str) -> str:
    """The request's credential, refused unless its scope is exactly `<server>.<tool>`. The
    signature is verified by the backend, which every call reaches with this same credential."""
    cred = (ctx.request_context.meta or {}).get("warden_credential")
    if not isinstance(cred, str) or not cred:
        raise tool_error("TOOL_CREDENTIAL_MISSING", "request _meta.warden_credential is absent")
    try:
        scope = scope_of(cred)
    except CredentialError as e:
        raise tool_error("TOOL_CREDENTIAL_INVALID", str(e)) from e
    if scope != expected_scope:
        raise tool_error(
            "TOOL_CREDENTIAL_INVALID", f"credential scope does not match tool {expected_scope}"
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
            except httpx.InvalidURL as e:  # an argument too long for a URL; nothing was sent
                raise tool_error("INVALID_ARGUMENT", "an argument is not valid") from e
            except httpx.RequestError as e:  # it may have been received
                text = f"no usable answer from the backend ({type(e).__name__})"
                raise tool_error("BACKEND_UNAVAILABLE", text) from e
        if r.is_success:
            return r.text
        try:
            body = r.json()
            reason, message = BACKEND_REASONS[body["code"]], body["message"]
        except (ValueError, KeyError, TypeError):
            log.warning("%s %s: HTTP %d %.200r", method, r.url.path, r.status_code, r.text)
            reason, message = "BACKEND_ERROR", "the backend answered with an error"
        raise tool_error(reason, f"{message} (HTTP {r.status_code})")

    return call


def build(name: str, *, transport: httpx.AsyncBaseTransport | None = None) -> MCPServer[Any]:
    if name not in SERVERS:
        raise ValueError(f"unknown tool server {name!r}; expected one of {', '.join(SERVERS)}")
    mcp = ToolServer(f"acme-{name}")

    @mcp.custom_route("/healthz", methods=["GET"])  # type: ignore[untyped-decorator]
    async def healthz(_: Request) -> Response:
        return JSONResponse({"status": "ok"})

    _track_tools(mcp)
    module = importlib.import_module(f"warden_tools.servers.{name}")
    module.register(mcp, make_backend(transport, name))
    return mcp
