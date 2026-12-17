import os
from collections.abc import AsyncIterator
from typing import Any

import asyncpg
import pytest
from warden_api.web.seed import ORG_USERS, run, seed

pytestmark = pytest.mark.integration

DEFAULT_URL = "postgres://warden:warden-dev-only@localhost:5432/warden_test?sslmode=disable"


def db_url() -> str:
    return os.environ.get("WARDEN_TEST_DATABASE_URL", DEFAULT_URL).replace(
        "@postgres:", "@localhost:"
    )


@pytest.fixture
async def conn() -> AsyncIterator[asyncpg.Connection]:
    c = await asyncpg.connect(db_url())
    tx = c.transaction()
    await tx.start()  # never touches the dev stack's real credentials: rolled back
    await c.execute("DELETE FROM user_credentials")
    try:
        yield c
    finally:
        await tx.rollback()
        await c.close()


def test_user_list_is_the_14_org_users() -> None:
    assert len(ORG_USERS) == 14 and len(set(ORG_USERS)) == 14


@pytest.mark.parametrize("pw", ["", "x" * 11])
async def test_bad_password_exits_2(
    pw: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("WARDEN_UI_PASSWORD", pw)
    monkeypatch.setenv("WARDEN_DATABASE_URL", db_url())
    assert await run([]) == 2
    assert "WARDEN_UI_PASSWORD" in capsys.readouterr().err


async def test_unset_hint_mode_exits_0(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("WARDEN_UI_PASSWORD", "")
    assert await run(["--hint-if-unset"]) == 0
    assert "No WARDEN_UI_PASSWORD in .env" in capsys.readouterr().out
    monkeypatch.setenv("WARDEN_UI_PASSWORD", "short")
    assert await run(["--hint-if-unset"]) == 2  # a too-short password is still an error


async def test_seed_14_rows_and_never_overwrites(conn: asyncpg.Connection) -> None:
    assert await seed(conn, "x" * 12) == 14
    first = {
        r["principal_id"]: r["password_hash"]
        for r in await conn.fetch("SELECT * FROM user_credentials")
    }
    assert set(first) == set(ORG_USERS)
    assert await seed(conn, "y" * 12) == 0
    second = {
        r["principal_id"]: r["password_hash"]
        for r in await conn.fetch("SELECT * FROM user_credentials")
    }
    assert second == first


async def test_auth_events_append_only(conn: asyncpg.Connection) -> None:
    await conn.execute("INSERT INTO auth_events (kind) VALUES ('t')")
    with pytest.raises(asyncpg.RaiseError, match="append-only"):
        await conn.execute("UPDATE auth_events SET kind = 'u'")


async def test_auth_events_no_delete_or_truncate(conn: asyncpg.Connection) -> None:
    await conn.execute("INSERT INTO auth_events (kind) VALUES ('t')")
    for stmt in ("DELETE FROM auth_events", "TRUNCATE auth_events"):
        with pytest.raises(asyncpg.RaiseError, match="append-only"):
            async with conn.transaction():  # savepoint: the failed statement aborts only this
                await conn.execute(stmt)


async def test_run_normal(
    conn: asyncpg.Connection, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """run() opens its own connection, so it is pointed at this test's rolled-back one."""

    class Shared:
        def transaction(self) -> Any:
            return conn.transaction()  # a savepoint inside the fixture's transaction

        async def close(self) -> None:
            pass

        async def fetch(self, *a: Any) -> Any:
            return await conn.fetch(*a)

        async def execute(self, *a: Any) -> Any:
            return await conn.execute(*a)

    async def connect(_: str) -> Shared:
        return Shared()

    monkeypatch.setattr("warden_api.web.seed.asyncpg.connect", connect)
    monkeypatch.setenv("WARDEN_UI_PASSWORD", "x" * 12)
    monkeypatch.setenv("WARDEN_DATABASE_URL", db_url())
    assert await run([]) == 0
    assert "14 credential(s) created" in capsys.readouterr().out
    assert await conn.fetchval("SELECT count(*) FROM user_credentials") == 14
    assert await run([]) == 0
    assert "0 credential(s) created" in capsys.readouterr().out
