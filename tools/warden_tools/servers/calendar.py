"""Acme calendar tools."""

from datetime import datetime, timedelta
from typing import Any

from mcp.server.mcpserver import Context, MCPServer

from warden_tools.servers.common import Backend


def _end(start: str) -> str:
    """One-hour default duration; falls back to the start text if it is not ISO 8601."""
    try:
        return (datetime.fromisoformat(start) + timedelta(hours=1)).isoformat()
    except (ValueError, OverflowError):
        return start


def register(mcp: MCPServer[Any], call: Backend) -> None:
    @mcp.tool()
    async def list_events(ctx: Context[Any, Any], date: str | None = None) -> str:
        """List the current user's calendar events, optionally only for a date (YYYY-MM-DD)."""
        params = {"date": date} if date else None
        return await call(ctx, "GET", "/v1/calendar/events", params=params)

    @mcp.tool()
    async def create_event(
        title: str, start: str, ctx: Context[Any, Any], attendees: list[str] | None = None
    ) -> str:
        """Create a one-hour calendar event. `start` is ISO 8601; `attendees` are emails."""
        payload = {"title": title, "start": start, "end": _end(start), "attendees": attendees or []}
        return await call(ctx, "POST", "/v1/calendar/events", json=payload)
