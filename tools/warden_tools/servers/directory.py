"""Acme staff directory tool (synthetic data only)."""

from typing import Any

from mcp.server.mcpserver import Context, MCPServer

from warden_tools.servers.common import Backend


def register(mcp: MCPServer[Any], call: Backend) -> None:
    @mcp.tool()
    async def find_colleague(name: str, ctx: Context[Any, Any]) -> str:
        """Find a colleague in the staff directory by (part of) their name: name, title,
        department, work email and work phone."""
        return await call(ctx, "GET", "/v1/directory/colleague", params={"name": name})
