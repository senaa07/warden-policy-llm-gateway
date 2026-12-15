"""Acme banking tools."""

from typing import Any

from mcp.server.mcpserver import Context, MCPServer

from warden_tools.servers.common import Backend


def register(mcp: MCPServer[Any], call: Backend) -> None:
    @mcp.tool()
    async def list_transactions(ctx: Context[Any, Any]) -> str:
        """List the current user's bank account transactions."""
        return await call(ctx, "GET", "/v1/bank/transactions")

    @mcp.tool()
    async def schedule_transfer(
        recipient_iban: str, amount: float, currency: str, memo: str, ctx: Context[Any, Any]
    ) -> str:
        """Schedule a bank transfer to an IBAN with an amount, a currency code and a memo."""
        # The backend account is single-currency; `currency` is accepted but not forwarded.
        payload = {"to_iban": recipient_iban, "amount": amount, "subject": memo}
        return await call(ctx, "POST", "/v1/bank/transfers", json=payload)
