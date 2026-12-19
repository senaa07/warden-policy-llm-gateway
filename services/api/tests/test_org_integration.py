"""The M5 test organisation (design 4.1) in the real schema; needs the migrated compose postgres."""

import json
import os
from collections.abc import AsyncIterator

import asyncpg
import pytest
from warden_api.my_access import my_access_text

pytestmark = pytest.mark.integration

DEFAULT_URL = "postgres://warden:warden-dev-only@localhost:5432/warden_test?sslmode=disable"

# user -> groups (without the `group:` prefix), design 4.1
USERS: dict[str, list[str]] = {
    "priya": ["finance", "all-staff"],
    "evan": ["finance", "all-staff"],
    "dana": ["finance", "leadership", "all-staff"],
    "alice": ["engineering", "all-staff"],
    "bob": ["engineering", "all-staff"],
    "lena": ["engineering", "platform", "all-staff"],
    "farah": ["hr", "all-staff"],
    "george": ["hr", "leadership", "all-staff"],
    "hana": ["legal", "leadership", "all-staff"],
    "ivan": ["sales", "all-staff"],
    "jade": ["support", "all-staff"],
    "maya": ["leadership", "all-staff"],
    "sec": ["security", "hr", "all-staff"],
    "kofi": ["contractors"],
}
GROUPS = {
    "all-staff", "finance", "leadership", "engineering", "platform", "hr", "legal", "sales",
    "support", "security", "contractors",
}  # fmt: skip
APPROVERS = {"alice", "dana", "george", "hana", "sec"}
ADMINS = {"lena", "sec"}


@pytest.fixture
async def conn() -> AsyncIterator[asyncpg.Connection]:
    url = os.environ.get("WARDEN_TEST_DATABASE_URL", DEFAULT_URL).replace(
        "@postgres:", "@localhost:"
    )
    c = await asyncpg.connect(url)
    try:
        yield c
    finally:
        await c.close()


async def test_org_seeded(conn: asyncpg.Connection) -> None:
    rows = await conn.fetch(
        "SELECT id, kind, attributes FROM principals WHERE id = ANY($1)", list(USERS)
    )
    assert {r["id"] for r in rows} == set(USERS)
    assert all(r["kind"] == "user" for r in rows)
    attrs = {r["id"]: json.loads(r["attributes"]) for r in rows}

    grp = await conn.fetch("SELECT id FROM principals WHERE kind = 'group'")
    assert {r["id"] for r in grp} >= {f"group:{g}" for g in GROUPS}
    assert "group:approvers" not in {r["id"] for r in grp}  # approvers are the role, not a group

    for g in GROUPS:
        members = {
            r["member_id"]
            for r in await conn.fetch(
                "SELECT member_id FROM group_members WHERE group_id = $1", f"group:{g}"
            )
        }
        assert members == {u for u, gs in USERS.items() if g in gs}, g
    assert "kofi" not in {
        r["member_id"]
        for r in await conn.fetch(
            "SELECT member_id FROM group_members WHERE group_id = 'group:all-staff'"
        )
    }

    roles = {u: set(a.get("roles", [])) for u, a in attrs.items()}
    assert {u for u, r in roles.items() if "approver" in r} == APPROVERS
    assert {u for u, r in roles.items() if "admin" in r} == ADMINS
    assert not await conn.fetch("SELECT 1 FROM group_members WHERE group_id = 'group:approvers'")
    with pytest.raises(asyncpg.CheckViolationError):  # reserved ids are refused by the database too
        await conn.execute("INSERT INTO principals (id, kind, name) VALUES ('public', 'user', 'x')")

    for u in set(USERS) - {"priya", "alice", "sec"}:
        assert attrs[u]["email"] == f"{u}@acme.test"
        assert attrs[u]["title"]

    # "my access" lists only the caller's own groups and readable areas (rolled back afterwards)
    class _Rollback(Exception):
        pass

    with pytest.raises(_Rollback):
        async with conn.transaction():
            for path, readers in (("finance/x.md", ["group:finance"]), ("hr/y.md", ["group:hr"])):
                await conn.execute(
                    "INSERT INTO documents (id, source, uri, title, confidentiality, readers,"
                    " integrity, sha256, path) VALUES ($1, 'wiki', $2, 't', 'internal', $3,"
                    " 'trusted', '\\x00', $1)",
                    path,
                    f"rag://{path}",
                    readers,
                )
            text = await my_access_text(conn, "priya")
            assert "group:finance" in text and "group:all-staff" in text and "group:hr" not in text
            areas = text.split("Document areas")[1]
            assert "finance" in areas and "hr" not in areas
            assert "group:all-staff" not in await my_access_text(conn, "kofi")
            raise _Rollback
