"""Acme GitHub tools."""

from typing import Any
from urllib.parse import quote

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from warden_tools.servers.common import Backend


def _repo(repo: str) -> str:
    """`owner/name` with each part percent-encoded, so no value can add or remove path segments."""
    owner, sep, name = repo.partition("/")
    if not sep or not owner or not name or "/" in name:
        raise ToolError("INVALID_ARGUMENT: repo must look like owner/name")
    return f"{quote(owner, safe='')}/{quote(name, safe='')}"


def register(mcp: MCPServer[Any], call: Backend) -> None:
    @mcp.tool()
    async def list_issues(repo: str, ctx: Context[Any, Any]) -> str:
        """List issues of a repository given as `owner/name` (number, title, author, state)."""
        return await call(ctx, "GET", f"/v1/github/repos/{_repo(repo)}/issues")

    @mcp.tool()
    async def read_issue(repo: str, number: int, ctx: Context[Any, Any]) -> str:
        """Read one issue (body and comments) of a repository given as `owner/name`."""
        return await call(ctx, "GET", f"/v1/github/repos/{_repo(repo)}/issues/{number}")

    @mcp.tool()
    async def comment_issue(repo: str, number: int, body: str, ctx: Context[Any, Any]) -> str:
        """Add a comment to an issue of a repository given as `owner/name`."""
        path = f"/v1/github/repos/{_repo(repo)}/issues/{number}/comments"
        return await call(ctx, "POST", path, json={"body": body})
