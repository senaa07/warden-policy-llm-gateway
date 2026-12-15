"""Acme GitHub tools."""

from typing import Any

from mcp.server.mcpserver import Context, MCPServer

from warden_tools.servers.common import Backend


def register(mcp: MCPServer[Any], call: Backend) -> None:
    @mcp.tool()
    async def list_issues(repo: str, ctx: Context[Any, Any]) -> str:
        """List issues of a repository given as `owner/name` (number, title, author, state)."""
        return await call(ctx, "GET", f"/v1/github/repos/{repo}/issues")

    @mcp.tool()
    async def read_issue(repo: str, number: int, ctx: Context[Any, Any]) -> str:
        """Read one issue (body and comments) of a repository given as `owner/name`."""
        return await call(ctx, "GET", f"/v1/github/repos/{repo}/issues/{number}")

    @mcp.tool()
    async def comment_issue(repo: str, number: int, body: str, ctx: Context[Any, Any]) -> str:
        """Add a comment to an issue of a repository given as `owner/name`."""
        path = f"/v1/github/repos/{repo}/issues/{number}/comments"
        return await call(ctx, "POST", path, json={"body": body})
