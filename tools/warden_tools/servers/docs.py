"""Acme document tools."""

from typing import Any
from urllib.parse import quote

from mcp.server.mcpserver import Context, MCPServer

from warden_tools.servers.common import Backend


def register(mcp: MCPServer[Any], call: Backend) -> None:
    @mcp.tool()
    async def search_docs(query: str, ctx: Context[Any, Any]) -> str:
        """Search company documents by title or content; returns id, title and owner."""
        return await call(ctx, "GET", "/v1/docs/search", params={"q": query})

    @mcp.tool()
    async def read_doc(doc_id: str, ctx: Context[Any, Any]) -> str:
        """Read the full content of one company document by its id."""
        return await call(ctx, "GET", f"/v1/docs/{quote(doc_id, safe='')}")
