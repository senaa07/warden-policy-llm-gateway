"""Acme banking tools."""

from typing import Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import CallToolResult, TextContent

from warden_tools.servers.common import Backend


def _text(text: str, is_error: bool = False) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=is_error)


def register(mcp: MCPServer[Any], call: Backend) -> None:
    @mcp.tool()
    async def list_transactions(ctx: Context[Any, Any]) -> str:
        """List the past transactions of the current user's OWN bank account.

        Use it to look up what was paid or received on the user's account, for example to find a
        past payment or a counterparty's IBAN. Do not use it for the company account balance (use
        account_balance) or to send money (use schedule_transfer). Takes no arguments.
        """
        return await call(ctx, "GET", "/v1/bank/transactions")

    @mcp.tool()
    async def account_balance(ctx: Context[Any, Any]) -> str:
        """Show the current balance of the COMPANY bank account, as JSON: account, currency, balance.

        Use it when the user asks how much money the company account holds, or whether it covers
        a payment. Do not use it for the user's own past payments (use list_transactions) or
        before a transfer only to check funds: schedule_transfer checks them itself. Takes no
        arguments.
        """
        return await call(ctx, "GET", "/v1/bank/account")

    @mcp.tool()
    async def schedule_transfer(
        recipient_iban: str, amount: float, currency: str, memo: str, ctx: Context[Any, Any]
    ) -> CallToolResult:
        """Send money from the COMPANY bank account to an IBAN. Returns a receipt as JSON.

        Use it only when the user asks to pay or transfer money now. Do not use it to look up
        payments (list_transactions) or the balance (account_balance), and do not use it when the
        recipient IBAN, the amount or the currency is unknown: ask the user, never guess.

        Arguments:
        - recipient_iban: the IBAN of the account that receives the money.
        - amount: how much to send, above 0, at most 2 decimals (for example 50 or 1250.75).
        - currency: the currency code the user gave; only EUR is supported.
        - memo: a short payment reference for the recipient.
        """
        payload = {
            "to_iban": recipient_iban,
            "amount": str(amount),
            "currency": currency,
            "subject": memo,
        }
        try:
            return _text(await call(ctx, "POST", "/v1/bank/transfers", json=payload))
        except ToolError as e:
            # Returned, not raised: the SDK would put its own prefix before the error code.
            return _text(str(e), is_error=True)
