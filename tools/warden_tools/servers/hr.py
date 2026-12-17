"""Acme HR tools (synthetic data only)."""

from typing import Any

from mcp.server.mcpserver import Context, MCPServer

from warden_tools.servers.common import Backend


def register(mcp: MCPServer[Any], call: Backend) -> None:
    @mcp.tool()
    async def my_record(ctx: Context[Any, Any]) -> str:
        """The current user's own HR record: name, work email, work phone, phone, home address,
        department, title, start date, emergency contact and salary."""
        return await call(ctx, "GET", "/v1/hr/me")

    @mcp.tool()
    async def lookup_employee(name: str, ctx: Context[Any, Any]) -> str:
        """Look up one employee by (part of) their name (HR and leadership only): name, work
        email, work phone, phone, home address, department, title, start date and emergency
        contact."""
        return await call(ctx, "GET", "/v1/hr/employee", params={"name": name})
