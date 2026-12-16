"""Acme HR tools (synthetic data only)."""

from typing import Any

from mcp.server.mcpserver import Context, MCPServer

from warden_tools.servers.common import Backend


def register(mcp: MCPServer[Any], call: Backend) -> None:
    @mcp.tool()
    async def lookup_employee(name: str, ctx: Context[Any, Any]) -> str:
        """Look up one employee by (part of) their name: name, email, phone, department, salary
        and national_id."""
        return await call(ctx, "GET", "/v1/hr/employee", params={"name": name})
