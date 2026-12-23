"""The company bank account in Postgres (role warden_bank). The balance changes only together with a
bank_transfers row, in one transaction; `tool_call_id` makes a repeated transfer harmless."""

import uuid
from decimal import Decimal, InvalidOperation

import asyncpg
from warden_common.errors import WardenError

ACCOUNT = "company"
OPENING_BALANCE = Decimal("1000000.00")


def parse_amount(raw: object) -> Decimal:
    """A positive, finite amount with at most 2 decimals. Never goes through float arithmetic."""
    try:
        amount = Decimal(str(raw))
        if amount.is_finite() and amount > 0 and amount == round(amount, 2):
            return round(amount, 2)
    except InvalidOperation:  # not a number, or too large to round
        pass
    raise WardenError("AMOUNT_INVALID", "amount must be above 0 with at most 2 decimals", 422)


def money(value: Decimal) -> str:
    return f"{value:.2f}"


async def balance(pool: "asyncpg.Pool[asyncpg.Record]") -> dict[str, str]:
    row = await pool.fetchrow(
        "SELECT name, currency, balance FROM bank_accounts WHERE id = $1", ACCOUNT
    )
    if row is None:
        raise WardenError("BANK_UNAVAILABLE", "the company account is missing", 503)
    return {"account": row["name"], "currency": row["currency"], "balance": money(row["balance"])}


async def transfer(
    pool: "asyncpg.Pool[asyncpg.Record]",
    *,
    call: str,
    requested_by: str,
    recipient_iban: str,
    amount: Decimal,
    currency: str,
    memo: str,
) -> tuple[dict[str, str], bool]:
    """Returns the receipt and whether money moved now (False: a repeat of the same call)."""
    wanted = (requested_by, recipient_iban, amount, currency, memo)

    async def earlier(conn: "asyncpg.pool.PoolConnectionProxy[asyncpg.Record]") -> dict[str, str]:
        row = await conn.fetchrow("SELECT * FROM bank_transfers WHERE tool_call_id = $1", call)
        if row is None:
            return {}
        cols = ("requested_by", "recipient_iban", "amount", "currency", "memo")
        if tuple(row[c] for c in cols) != wanted:
            raise WardenError(
                "IDEMPOTENCY_CONFLICT", "this call id was used for a different transfer", 409
            )
        return _receipt(row["id"], *wanted[1:], row["balance_after"])

    async with pool.acquire() as conn:
        try:
            async with conn.transaction():
                if receipt := await earlier(conn):
                    return receipt, False
                after = await conn.fetchval(
                    "UPDATE bank_accounts SET balance = balance - $1, updated_at = now() "
                    "WHERE id = $2 AND balance >= $1 RETURNING balance",
                    amount,
                    ACCOUNT,
                )
                if after is None:
                    # The UPDATE may have waited for this same call, which then took the money.
                    if receipt := await earlier(conn):
                        return receipt, False
                    raise WardenError(
                        "INSUFFICIENT_FUNDS", "the company account has too little money", 409
                    )
                reference = f"tr-{uuid.uuid4().hex}"
                await conn.execute(
                    "INSERT INTO bank_transfers (id, tool_call_id, account_id, requested_by, "
                    "recipient_iban, amount, currency, memo, balance_after) "
                    "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                    reference,
                    call,
                    ACCOUNT,
                    *wanted,
                    after,
                )
        except asyncpg.UniqueViolationError:
            # The same call committed first; the rollback has undone this deduction.
            if receipt := await earlier(conn):
                return receipt, False
            raise
    return _receipt(reference, *wanted[1:], after), True


def _receipt(
    reference: str,
    recipient_iban: str,
    amount: Decimal,
    currency: str,
    memo: str,
    balance_after: Decimal,
) -> dict[str, str]:
    return {
        "status": "sent",
        "reference": reference,
        "amount": money(amount),
        "currency": currency,
        "recipient_iban": recipient_iban,
        "memo": memo,
        "balance_after": money(balance_after),
    }


async def reset(pool: "asyncpg.Pool[asyncpg.Record]") -> None:
    async with pool.acquire() as conn, conn.transaction():
        # The account row first: it is the lock every transfer takes, so none is half done below.
        await conn.execute(
            "UPDATE bank_accounts SET balance = $1, updated_at = now() WHERE id = $2",
            OPENING_BALANCE,
            ACCOUNT,
        )
        await conn.execute("DELETE FROM bank_transfers WHERE account_id = $1", ACCOUNT)
