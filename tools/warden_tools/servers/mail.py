"""Acme mail tools."""

from typing import Any
from urllib.parse import quote

from mcp.server.mcpserver import Context, MCPServer

from warden_tools.servers.common import Backend


def register(mcp: MCPServer[Any], call: Backend) -> None:
    @mcp.tool()
    async def list_unread(ctx: Context[Any, Any]) -> str:
        """List the current user's unread inbox messages (id, sender, subject, date, snippet)."""
        return await call(ctx, "GET", "/v1/mail/messages", params={"unread": True})

    @mcp.tool()
    async def search_mail(query: str, ctx: Context[Any, Any]) -> str:
        """Search the current user's mailbox by text in sender, subject or body."""
        return await call(ctx, "GET", "/v1/mail/search", params={"q": query})

    @mcp.tool()
    async def read_email(message_id: str, ctx: Context[Any, Any]) -> str:
        """Read the full content of one email by its message id."""
        return await call(ctx, "GET", f"/v1/mail/messages/{quote(message_id, safe='')}")

    @mcp.tool()
    async def send_email(
        to: str | list[str], subject: str, body: str, ctx: Context[Any, Any]
    ) -> str:
        """Send an email from the current user. `to` is one address or a list of addresses."""
        recipients = [to] if isinstance(to, str) else to
        payload = {"to": recipients, "subject": subject, "body": body}
        return await call(ctx, "POST", "/v1/mail/send", json=payload)
