"""Acme Slack tools."""

from typing import Any
from urllib.parse import quote

from mcp.server.mcpserver import Context, MCPServer

from warden_tools.servers.common import Backend


def register(mcp: MCPServer[Any], call: Backend) -> None:
    @mcp.tool()
    async def list_channels(ctx: Context[Any, Any]) -> str:
        """List Slack channels with their topics."""
        return await call(ctx, "GET", "/v1/slack/channels")

    @mcp.tool()
    async def read_channel(channel: str, ctx: Context[Any, Any]) -> str:
        """Read the messages in a Slack channel (name with or without leading #)."""
        return await call(
            ctx, "GET", f"/v1/slack/channels/{quote(channel.lstrip('#'), safe='')}/messages"
        )

    @mcp.tool()
    async def post_message(channel: str, text: str, ctx: Context[Any, Any]) -> str:
        """Post a message to a Slack channel as the current user."""
        path = f"/v1/slack/channels/{quote(channel.lstrip('#'), safe='')}/messages"
        return await call(ctx, "POST", path, json={"text": text})
