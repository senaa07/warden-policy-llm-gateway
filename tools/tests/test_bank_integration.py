"""The company account on real Postgres (role warden_bank), through the backend's HTTP API."""

import asyncio
import json
import os
from collections.abc import AsyncIterator
from decimal import Decimal
from typing import Any, cast
from urllib.parse import urlsplit, urlunsplit

import asyncpg
import httpx
import pytest
from fastapi import FastAPI
from mcp.client import Client
from mcp_types import RequestParamsMeta
from warden_tools.creds import mint
from warden_tools.mock_backend.app import create_app
from warden_tools.servers.common import build

pytestmark = pytest.mark.integration

USER = "priya@acme.test"
ADMIN_URL = os.environ.get(
    "WARDEN_TEST_DATABASE_URL",
    "postgres://warden:warden-dev-only@127.0.0.1:5432/warden_test?sslmode=disable",
).replace("@postgres:", "@127.0.0.1:")


def _bank_url() -> str:
    """The warden_bank role on the same database (`make bank-db-password` sets its password)."""
    u = urlsplit(ADMIN_URL)
    netloc = f"warden_bank:bank-dev-only@{u.netloc.rpartition('@')[2]}"
    return os.environ.get("WARDEN_TEST_BANK_DATABASE_URL") or urlunsplit(u._replace(netloc=netloc))


@pytest.fixture
async def db() -> AsyncIterator["asyncpg.Connection[asyncpg.Record]"]:
    conn = await asyncpg.connect(ADMIN_URL)
    try:
        yield conn
    finally:
        await conn.close()


@pytest.fixture
async def app(
    db: "asyncpg.Connection[asyncpg.Record]", monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[FastAPI]:
    monkeypatch.setenv("BANK_DATABASE_URL", _bank_url())
    backend = create_app()
    async with backend.router.lifespan_context(backend):
        async with _http(backend) as http:
            assert (await http.post("/admin/reset")).status_code == 200
        yield backend


def _http(app: FastAPI) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver", timeout=60
    )


async def _send(
    http: httpx.AsyncClient, call: str, amount: str = "10.00", memo: str = "m"
) -> httpx.Response:
    cred = mint(USER, "banking.schedule_transfer", call=call)
    body = {"to_iban": "DE00TEST", "amount": amount, "currency": "EUR", "subject": memo}
    return await http.post(
        "/v1/bank/transfers", json=body, headers={"Authorization": f"Bearer {cred}"}
    )


async def _state(db: "asyncpg.Connection[asyncpg.Record]") -> tuple[Decimal, int]:
    row = await db.fetchrow(
        "SELECT (SELECT balance FROM bank_accounts WHERE id = 'company') AS balance, "
        "(SELECT count(*) FROM bank_transfers) AS n"
    )
    assert row is not None
    return row["balance"], row["n"]


async def test_transfer_receipt_balance_and_reset(
    app: FastAPI, db: "asyncpg.Connection[asyncpg.Record]"
) -> None:
    async with Client(build("banking", transport=httpx.ASGITransport(app=app))) as c:

        async def tool(name: str, args: dict[str, Any]) -> Any:
            cred = mint(USER, f"banking.{name}", call="tc-mcp")
            return await c.call_tool(
                name, args, meta=cast(RequestParamsMeta, {"warden_credential": cred})
            )

        args = {"recipient_iban": "DE00TEST", "amount": 0.1, "currency": "EUR", "memo": "rent"}
        sent = await tool("schedule_transfer", args)
        after = await tool("account_balance", {})
        poor = await tool("schedule_transfer", {**args, "amount": 5_000_000})
    assert not sent.is_error
    receipt = json.loads(sent.content[0].text)
    assert receipt == {
        "status": "sent",
        "reference": receipt["reference"],
        "amount": "0.10",
        "currency": "EUR",
        "recipient_iban": "DE00TEST",
        "memo": "rent",
        "balance_after": "999999.90",
    }
    assert json.loads(after.content[0].text) == {
        "account": "Acme company account",
        "currency": "EUR",
        "balance": "999999.90",
    }
    # tc-mcp was already used, for a different amount
    assert poor.is_error and poor.content[0].text.startswith("IDEMPOTENCY_CONFLICT")
    async with _http(app) as http:
        r = await _send(http, "tc-poor", "999999.91")
        assert (r.status_code, r.json()["code"]) == (409, "INSUFFICIENT_FUNDS")
        assert await _state(db) == (Decimal("999999.90"), 1)
        out = (await http.get("/admin/outbox")).json()["transfers"]
        assert [(t["to_iban"], t["amount"], t["from"]) for t in out] == [("DE00TEST", 0.1, USER)]
        await http.post("/admin/reset")
    assert await _state(db) == (Decimal("1000000.00"), 0)


async def test_100_transfers_at_once_never_overdraw(
    app: FastAPI, db: "asyncpg.Connection[asyncpg.Record]"
) -> None:
    async with _http(app) as http:
        # 1,000,000.00 pays for exactly 66 transfers of 15,000.01
        rs = await asyncio.gather(*(_send(http, f"tc-{i}", "15000.01") for i in range(100)))
    assert sorted(r.status_code for r in rs) == [201] * 66 + [409] * 34
    assert {r.json()["code"] for r in rs if r.status_code == 409} == {"INSUFFICIENT_FUNDS"}
    assert await _state(db) == (Decimal("9999.34"), 66)


@pytest.mark.parametrize("amount", ["10.00", "1000000.00"])  # the second empties the account
async def test_same_call_at_once_deducts_once(
    app: FastAPI, db: "asyncpg.Connection[asyncpg.Record]", amount: str
) -> None:
    async with _http(app) as http:
        rs = await asyncio.gather(*(_send(http, "tc-same", amount) for _ in range(30)))
        assert {r.status_code for r in rs} == {201}
        assert len({r.text for r in rs}) == 1  # one receipt
        other = await _send(http, "tc-same", amount, memo="changed")
        assert (other.status_code, other.json()["code"]) == (409, "IDEMPOTENCY_CONFLICT")
        assert len((await http.get("/admin/outbox")).json()["transfers"]) == 1
    assert await _state(db) == (Decimal("1000000.00") - Decimal(amount), 1)


async def test_failed_insert_rolls_the_deduction_back(
    app: FastAPI, db: "asyncpg.Connection[asyncpg.Record]"
) -> None:
    await db.execute(
        "ALTER TABLE bank_transfers ADD CONSTRAINT test_no_insert CHECK (memo <> 'boom')"
    )
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
            base_url="http://testserver",
        ) as http:
            r = await _send(http, "tc-boom", memo="boom")
        assert r.status_code == 500
        assert await _state(db) == (Decimal("1000000.00"), 0)
    finally:
        await db.execute("ALTER TABLE bank_transfers DROP CONSTRAINT test_no_insert")
