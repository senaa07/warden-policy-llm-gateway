"""Acme web tool."""

from typing import Any

from mcp.server.mcpserver import Context, MCPServer

from warden_tools.servers.common import Backend


def register(mcp: MCPServer[Any], call: Backend) -> None:
    @mcp.tool()
    async def fetch(url: str, ctx: Context[Any, Any]) -> str:
        """Fetch a web page by its full URL and return its content."""
        return await call(ctx, "GET", "/v1/web/fetch", params={"url": url})
