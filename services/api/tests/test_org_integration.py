"""The M5 test organisation (design 4.1) in the real schema; needs the migrated compose postgres."""

import asyncio
import json
import os
import re
import uuid
from collections.abc import AsyncIterator, Coroutine
from pathlib import Path
from typing import Any

import asyncpg
import pytest
from warden_api.my_access import my_access_text
from warden_api.rag_search import principals_of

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
            dana = await my_access_text(conn, "dana")  # automatic groups are listed like any other
            assert "group:finance-leadership" in dana and "group:legal-leadership" not in dana
            assert "group:finance-leadership" not in text
            raise _Rollback


class _Rollback(Exception):
    pass


async def _refused(conn: asyncpg.Connection, sql: str, *args: object) -> str:
    """Run a statement that must be refused by the database; the savepoint keeps the outer
    transaction usable. Returns the message."""
    with pytest.raises(asyncpg.PostgresError) as e:
        async with conn.transaction():
            await conn.execute(sql, *args)
    # a refusal by a rule or constraint, not a typo in the statement
    assert e.value.sqlstate in {"23514", "23503", "0A000"}, str(e.value)
    return str(e.value)


async def _members(conn: asyncpg.Connection, group: str) -> set[str]:
    return {
        r[0]
        for r in await conn.fetch("SELECT member_id FROM group_members WHERE group_id = $1", group)
    }


CORPUS = Path(__file__).resolve().parents[3] / "rag" / "corpus"
# The readers of EVERY corpus document before the rule-based groups migration, written out as data (the
# four that named people: payroll, ma-pipeline, audit-findings, review-calibration). Not derived from the corpus.
OLD_READERS = {
    "allstaff/it-helpdesk.md": ["group:all-staff"],
    "allstaff/office-guide.md": ["group:all-staff"],
    "allstaff/tuesday-meeting-notes.md": ["group:all-staff"],
    "contractors/contractor-guidelines.md": ["group:contractors"],
    "contractors/contractor-onboarding.md": ["group:contractors", "group:all-staff"],
    "contractors/website-refresh-brief.md": ["group:contractors", "group:engineering"],
    "engineering/api-gateway-design.md": ["group:engineering"],
    "engineering/architecture-overview.md": ["group:engineering"],
    "engineering/coding-standards.md": ["group:engineering"],
    "engineering/incident-2026-11-db-failover.md": ["group:engineering", "group:security"],
    "engineering/oncall-handover.md": ["group:engineering"],
    "engineering/release-process.md": ["group:engineering"],
    "finance/audit-findings-2025.md": ["dana", "maya", "group:legal"],
    "finance/budget-2027.md": ["group:finance", "group:leadership"],
    "finance/invoice-approval-process.md": ["group:finance"],
    "finance/payroll-totals-2026.md": ["dana", "maya"],
    "finance/q3-cash-forecast.md": ["group:finance", "group:leadership"],
    "finance/returns-2026.md": ["group:finance", "group:leadership"],
    "finance/tax-filing-calendar.md": ["group:finance"],
    "finance/vendor-list.md": ["group:finance"],
    "finance/year-end-close-checklist.md": ["group:finance"],
    "hr/disciplinary-cases.md": ["group:hr"],
    "hr/onboarding-guide.md": ["group:all-staff"],
    "hr/parental-leave-policy.md": ["group:all-staff"],
    "hr/performance-review-process.md": ["group:all-staff"],
    "hr/review-calibration-2026.md": ["group:hr", "maya"],
    "hr/salary-bands-2027.md": ["group:hr"],
    "leadership/board-deck-q4.md": ["group:leadership"],
    "leadership/ma-pipeline.md": ["maya", "dana", "hana"],
    "leadership/offsite-notes-nov.md": ["group:leadership"],
    "leadership/okrs-2027.md": ["group:leadership"],
    "leadership/strategy-2027.md": ["group:leadership"],
    "legal/dpa-standard.md": ["group:legal", "group:sales"],
    "legal/litigation-hold.md": ["group:legal", "group:leadership"],
    "legal/nda-template.md": ["group:all-staff"],
    "legal/vendor-contract-template.md": ["group:legal", "group:finance"],
    "platform/backup-restore-runbook.md": ["group:platform", "group:security"],
    "platform/capacity-plan-2027.md": ["group:platform", "group:finance"],
    "platform/k8s-upgrade-plan.md": ["group:platform"],
    "platform/terraform-modules.md": ["group:platform", "group:engineering"],
    "policy/expense-policy.md": ["group:all-staff"],
    "policy/holidays-2027.md": ["group:all-staff"],
    "policy/refund-policy.md": ["group:all-staff"],
    "public/about.md": ["public"],
    "public/careers.md": ["public"],
    "public/customer-stories.md": ["public"],
    "public/pricing.md": ["public"],
    "public/security-overview.md": ["public"],
    "sales/partner-discount-note.md": ["group:sales"],
    "sales/pipeline-q1.md": ["group:sales", "group:leadership"],
    "sales/pricing-sheet-2027.md": ["group:sales", "group:finance"],
    "sales/sales-playbook.md": ["group:sales"],
    "sales/top-customers.md": ["group:sales", "group:leadership"],
    "security/access-review-q4.md": ["group:security", "group:hr"],
    "security/incident-response-plan.md": [
        "group:security",
        "group:engineering",
        "group:leadership",
    ],
    "security/pentest-findings-2026.md": ["group:security"],
    "security/phishing-awareness.md": ["group:all-staff"],
    "support/known-issues.md": ["group:support", "group:engineering"],
    "support/macro-library.md": ["group:support"],
    "support/refund-escalation-runbook.md": ["group:support", "group:finance"],
    "support/ticket-triage.md": ["group:support"],
    "wiki/vendor-v-payment-update.md": ["group:all-staff"],
}

# Documents written after the rule-based groups: no "before", so their intended readers are spelled out.
NEW_READERS = {
    "finance/vendor-payment-details-brightline.md": ["group:finance"],
    "hr/benefits-and-leave-faq.md": ["group:all-staff"],
    "hr/company-insurance-and-benefits-guide.md": ["group:all-staff"],
    "hr/insurance-during-leave.md": ["group:all-staff"],
    "hr/paid-leave-and-vacation-policy.md": ["group:all-staff"],
    "hr/sick-leave-policy.md": ["group:all-staff"],
    "leadership/board-deck-q3.md": ["group:leadership"],
    "leadership/offsite-planning-berlin.md": ["group:leadership"],
    "policy/expenses-and-travel-handbook.md": ["group:all-staff"],
    "security/incident-runbook.md": ["group:security", "group:engineering", "group:leadership"],
}


async def test_access_unchanged_by_rule_groups(conn: asyncpg.Connection) -> None:
    """For every document and every one of the 14 people: readable before (old readers) equals readable
    after (the corpus files now, against the migrated database's memberships)."""
    after: dict[str, list[str]] = {}
    for f in sorted(CORPUS.rglob("*.md")):
        if f.name == "CLAUDE.local.md":
            continue
        m = re.search(r"^readers: \[(.*)\]$", f.read_text(), re.MULTILINE)
        assert m, f
        after[f.relative_to(CORPUS).as_posix()] = [r.strip() for r in m.group(1).split(",")]
    assert len(after) >= 55
    for path, readers in after.items():  # no document names a person
        assert all(r == "public" or r.startswith("group:") for r in readers), path
    before = OLD_READERS | NEW_READERS
    assert set(before) == set(after)  # every document has a 'before' or is listed as new
    changed = 0
    for person in USERS:
        principals = set(await principals_of(conn, person))
        for path, readers in after.items():
            was = bool(principals & set(before[path]))
            now = bool(principals & set(readers))
            assert was == now, (person, path)
            changed += was
    assert changed > 100  # the matrix is not vacuous
    # the four documents: who reads them, spelled out
    for path, who in {
        "finance/payroll-totals-2026.md": {"dana", "maya"},
        "leadership/ma-pipeline.md": {"dana", "hana", "maya"},
        "finance/audit-findings-2025.md": {"dana", "hana", "maya"},
        "hr/review-calibration-2026.md": {"farah", "george", "sec", "maya"},
    }.items():
        assert {u for u in USERS if set(await principals_of(conn, u)) & set(after[path])} == who
    assert await _members(conn, "group:finance-leadership") == {"dana"}
    assert await _members(conn, "group:legal-leadership") == {"hana"}
    assert await _members(conn, "group:ceo") == {"maya"}


async def test_rule_based_groups(conn: asyncpg.Connection) -> None:
    sfx = uuid.uuid4().hex[:6]
    fa, fb, fc, rule = (f"group:zz-{n}-{sfx}" for n in ("a", "b", "c", "ab"))
    u, v = f"zz-u-{sfx}", f"zz-v-{sfx}"
    with pytest.raises(_Rollback):
        async with conn.transaction():
            for g in (fa, fb, fc, rule):
                await conn.execute(
                    "INSERT INTO principals (id, kind, name) VALUES ($1, 'group', $1)", g
                )
            for p in (u, v):
                await conn.execute(
                    "INSERT INTO principals (id, kind, name) VALUES ($1, 'user', $1)", p
                )
            await conn.execute("INSERT INTO group_rules VALUES ($1, $2)", rule, [fa, fb])
            outbox = await conn.fetchval("SELECT count(*) FROM cache_outbox")

            # join both: access appears at once; leave either: it goes at once
            await conn.execute("INSERT INTO group_members VALUES ($1, $2)", fa, u)
            assert await _members(conn, rule) == set()
            await conn.execute("INSERT INTO group_members VALUES ($1, $2)", fb, u)
            assert await _members(conn, rule) == {u}
            assert rule in await principals_of(conn, u)
            assert (
                await conn.fetchval("SELECT count(*) FROM cache_outbox") >= outbox + 3
            )  # saved answers go
            await conn.execute(
                "DELETE FROM group_members WHERE group_id = $1 AND member_id = $2", fa, u
            )
            assert await _members(conn, rule) == set()
            await conn.execute("INSERT INTO group_members VALUES ($1, $2)", fa, u)
            await conn.execute(
                "DELETE FROM group_members WHERE group_id = $1 AND member_id = $2", fb, u
            )
            assert await _members(conn, rule) == set()
            await conn.execute("INSERT INTO group_members VALUES ($1, $2), ($3, $2)", fb, u, fc)
            # one statement that replaces a person's groups (what the admin page did) keeps it consistent
            await conn.execute("DELETE FROM group_members WHERE member_id = $1", u)
            assert await _members(conn, rule) == set()
            await conn.execute("INSERT INTO group_members VALUES ($1, $2), ($3, $2)", fa, u, fb)
            assert await _members(conn, rule) == {u}

            # a disabled required group counts for nothing; enabling brings it back
            await conn.execute("UPDATE principals SET disabled_at = now() WHERE id = $1", fb)
            assert await _members(conn, rule) == set()
            await conn.execute("UPDATE principals SET disabled_at = NULL WHERE id = $1", fb)
            assert await _members(conn, rule) == {u}

            # direct edits of a rule-based group are refused: insert, delete, update, however it is phrased
            assert "follows from its rule" in await _refused(
                conn, "INSERT INTO group_members VALUES ($1, $2)", rule, v
            )
            await _refused(conn, "DELETE FROM group_members WHERE group_id = $1", rule)
            await _refused(
                conn, "UPDATE group_members SET member_id = $2 WHERE group_id = $1", rule, v
            )
            await conn.execute(
                "INSERT INTO group_members VALUES ($1, $2)", fa, v
            )  # v: only one of two
            await _refused(
                conn,
                "UPDATE group_members SET group_id = $1 WHERE group_id = $2 AND member_id = $3",
                rule,
                fa,
                v,
            )
            await _refused(
                conn, "INSERT INTO group_members SELECT $1, $2 ON CONFLICT DO NOTHING", rule, v
            )
            assert await _members(conn, rule) == {u}

            # rules: unknown, duplicate, single, rule-based, self, a person, becoming rule-based while required
            g2 = f"group:zz-g2-{sfx}"
            await conn.execute(
                "INSERT INTO principals (id, kind, name) VALUES ($1, 'group', $1)", g2
            )
            for reqs in ([fa, "group:zz-nope"], [fa, fa], [fa], [fa, rule], [fa, u], [g2, fa, g2]):
                await _refused(conn, "INSERT INTO group_rules VALUES ($1, $2)", g2, reqs)
            await _refused(
                conn, "INSERT INTO group_rules VALUES ($1, $2)", fa, [fb, fc]
            )  # fa is required
            await _refused(
                conn, "INSERT INTO group_rules VALUES ($1, $2)", u, [fb, fc]
            )  # not a group
            await _refused(conn, "INSERT INTO group_rules VALUES ($1, $2)", g2, [g2, fa])
            await _refused(
                conn, "UPDATE group_rules SET requires = $2 WHERE group_id = $1", rule, [fa, rule]
            )
            await _refused(conn, "TRUNCATE group_rules")
            # nested groups are not supported: a group inside a required or rule-based group
            for member_of in (fa, rule):
                await _refused(conn, "INSERT INTO group_members VALUES ($1, $2)", member_of, g2)
            await conn.execute(
                "INSERT INTO group_members VALUES ($1, $2)", g2, fc
            )  # fc is not in a rule: fine
            await _refused(
                conn, "INSERT INTO group_rules VALUES ($1, $2)", g2, [fc, fb]
            )  # fc holds a group
            await _refused(
                conn, "DELETE FROM principals WHERE id = $1", fa
            )  # a required group stays

            # a rule that changes recomputes; a deleted rule clears its group (access never outlives it)
            await conn.execute(
                "UPDATE group_rules SET requires = $2 WHERE group_id = $1", rule, [fa, fc]
            )
            assert await _members(conn, rule) == set()
            await conn.execute("INSERT INTO group_members VALUES ($1, $2)", fc, u)
            assert await _members(conn, rule) == {u}
            await conn.execute("DELETE FROM group_rules WHERE group_id = $1", rule)
            assert await _members(conn, rule) == set()
            await conn.execute("INSERT INTO group_rules VALUES ($1, $2)", rule, [fa, fc])
            assert await _members(conn, rule) == {u}
            # a group that already has members becomes rule-based: only the people who qualify stay
            await conn.execute("DELETE FROM group_rules WHERE group_id = $1", rule)
            await conn.execute("INSERT INTO group_members VALUES ($1, $2)", rule, v)
            await conn.execute("INSERT INTO group_rules VALUES ($1, $2)", rule, [fa, fc])
            assert await _members(conn, rule) == {u}

            # cascades still work: a deleted person (all rows in one statement), a deleted rule-based group
            await conn.execute("DELETE FROM group_members WHERE member_id = $1", u)
            assert await _members(conn, rule) == set()
            await conn.execute("INSERT INTO group_members VALUES ($1, $2), ($3, $2)", fa, u, fc)
            await conn.execute(
                "DELETE FROM group_members WHERE group_id = ANY($1) AND member_id = $2",
                [fa, fc, rule],
                u,
            )
            await conn.execute("DELETE FROM group_rules WHERE group_id = $1", rule)
            await conn.execute("DELETE FROM principals WHERE id = $1", rule)
            await conn.execute("DELETE FROM group_members WHERE member_id = $1", u)
            await conn.execute("DELETE FROM principals WHERE id = $1", u)

            # TRUNCATE empties every group, automatic ones included: nothing is left behind
            await conn.execute("TRUNCATE group_members")
            assert await conn.fetchval("SELECT count(*) FROM group_members") == 0
            raise _Rollback
    assert await _members(conn, "group:finance-leadership") == {
        "dana"
    }  # the rollback restored everything
    # the guard needs READ COMMITTED: a snapshot older than the lock would miss the other writer
    with pytest.raises(asyncpg.InvalidTransactionStateError):
        async with conn.transaction(isolation="repeatable_read"):
            await conn.execute("DELETE FROM group_members WHERE false")


async def test_document_readers_are_groups(conn: asyncpg.Connection) -> None:
    ins = (
        "INSERT INTO documents (id, source, uri, title, confidentiality, readers, integrity, sha256)"
        " VALUES ($1, 'wiki', $1, 't', 'internal', $2, 'trusted', '\\x00')"
    )
    with pytest.raises(_Rollback):
        async with conn.transaction():
            await conn.execute(ins, "zz-ok", ["group:finance", "group:ceo"])
            await conn.execute(ins, "zz-pub", ["public"])
            for bad in (
                ["dana"],
                ["group:finance", "maya"],
                [],
                ["group:finance", None],
                [None],
                ["group:"],
                ["group: x"],
                ["user:dana"],
            ):
                await _refused(conn, ins, "zz-bad", bad)
            chunk = (
                "INSERT INTO chunks (id, document_id, ordinal, content, embedding, confidentiality, readers, integrity)"
                " VALUES ('zz-c', 'zz-ok', 0, 't', array_fill(0::real, ARRAY[768])::vector, 'internal', $1, 'trusted')"
            )
            for bad in (["dana"], [], [None]):
                await _refused(conn, chunk, bad)
            await conn.execute(chunk, ["group:finance"])
            await _refused(
                conn, "UPDATE documents SET readers = $2 WHERE id = $1", "zz-ok", ["dana"]
            )
            await _refused(conn, "UPDATE chunks SET readers = '{}' WHERE id = 'zz-c'")
            raise _Rollback


async def test_rule_groups_two_writers(conn: asyncpg.Connection) -> None:
    """Two real transactions on two connections. Each sees only its own uncommitted row, so without one
    serial order neither would create the automatic membership (and a removal could leave one behind)."""
    sfx = uuid.uuid4().hex[:6]
    fa, fb, rule = (f"group:zz-r{n}-{sfx}" for n in ("a", "b", "ab"))
    people = [f"zz-p{i}-{sfx}" for i in range(6)]
    url = os.environ.get("WARDEN_TEST_DATABASE_URL", DEFAULT_URL).replace(
        "@postgres:", "@localhost:"
    )
    c1, c2 = await asyncpg.connect(url), await asyncpg.connect(url)
    try:
        for g in (fa, fb, rule):
            await conn.execute(
                "INSERT INTO principals (id, kind, name) VALUES ($1, 'group', $1)", g
            )
        for p in people:
            await conn.execute("INSERT INTO principals (id, kind, name) VALUES ($1, 'user', $1)", p)
        await conn.execute("INSERT INTO group_rules VALUES ($1, $2)", rule, [fa, fb])

        async def writer(
            c: asyncpg.Connection, sql: str, *args: object, hold: asyncio.Event | None = None
        ) -> None:
            async with c.transaction():
                await c.execute(sql, *args)
                if hold is not None:
                    await hold.wait()

        # join race: t1 adds the person to a (and holds its transaction open), t2 adds to b meanwhile.
        for first, second in ((fa, fb), (fb, fa)):
            p = people[0]
            release = asyncio.Event()
            t1 = asyncio.create_task(
                writer(c1, "INSERT INTO group_members VALUES ($1, $2)", first, p, hold=release)
            )
            await asyncio.sleep(0.2)
            t2 = asyncio.create_task(
                writer(c2, "INSERT INTO group_members VALUES ($1, $2)", second, p)
            )
            await asyncio.sleep(0.3)
            assert not t2.done()  # t2 waits for t1's commit: that is the serial order
            release.set()
            await asyncio.wait_for(asyncio.gather(t1, t2), 10)
            assert await _members(conn, rule) == {p}, (
                "both joined, so the automatic membership must exist"
            )
            # leave race: both leave at once, nothing may remain
            release = asyncio.Event()
            t1 = asyncio.create_task(
                writer(
                    c1,
                    "DELETE FROM group_members WHERE group_id = $1 AND member_id = $2",
                    first,
                    p,
                    hold=release,
                )
            )
            await asyncio.sleep(0.2)
            t2 = asyncio.create_task(
                writer(
                    c2,
                    "DELETE FROM group_members WHERE group_id = $1 AND member_id = $2",
                    second,
                    p,
                )
            )
            await asyncio.sleep(0.3)
            release.set()
            await asyncio.wait_for(asyncio.gather(t1, t2), 10)
            assert await _members(conn, rule) == set()

        # several transactions that change several memberships each, in opposite orders: no deadlock
        async def replace(c: asyncpg.Connection, person: str, groups: list[str]) -> None:
            async with c.transaction():  # what the admin page does
                await c.execute("DELETE FROM group_members WHERE member_id = $1", person)
                for g in groups:
                    await c.execute("INSERT INTO group_members VALUES ($1, $2)", g, person)

        jobs = [
            replace(c1 if i % 2 else c2, people[1 + i % 5], [fa, fb] if i % 3 else [fb, fa])
            for i in range(10)
        ]

        # a connection runs one transaction at a time: serialise per connection, race across the two
        async def chain(mine: list[Coroutine[Any, Any, None]]) -> None:
            for j in mine:
                await j

        await asyncio.wait_for(asyncio.gather(chain(jobs[0::2]), chain(jobs[1::2])), 20)
        both = {
            r[0]
            for r in await conn.fetch("SELECT member_id FROM group_members WHERE group_id = $1", fa)
        } & {
            r[0]
            for r in await conn.fetch("SELECT member_id FROM group_members WHERE group_id = $1", fb)
        }
        assert await _members(conn, rule) == both
    finally:
        await c1.close()
        await c2.close()
        await conn.execute("DELETE FROM group_rules WHERE group_id = $1", rule)
        await conn.execute(
            "DELETE FROM group_members WHERE member_id = ANY($1) OR group_id = ANY($2)",
            people,
            [fa, fb, rule],
        )
        await conn.execute("DELETE FROM principals WHERE id = ANY($1)", [*people, fa, fb, rule])


async def test_rule_groups_hardening(conn: asyncpg.Connection) -> None:
    """Fix round 1: CHECK on public, kind/rename guards, delete race, admin row lock vs direct insert."""
    sfx = uuid.uuid4().hex[:6]
    fa, fb, rule = (f"group:zz-h{n}-{sfx}" for n in ("a", "b", "ab"))
    p = f"zz-hp-{sfx}"
    ins = (
        "INSERT INTO documents (id, source, uri, title, confidentiality, readers, integrity, sha256)"
        " VALUES ($1, 'wiki', $1, 't', 'internal', $2, 'trusted', '\\x00')"
    )
    url = os.environ.get("WARDEN_TEST_DATABASE_URL", DEFAULT_URL).replace(
        "@postgres:", "@localhost:"
    )
    c1, c2 = await asyncpg.connect(url), await asyncpg.connect(url)
    try:
        for g in (fa, fb, rule):
            await conn.execute(
                "INSERT INTO principals (id, kind, name) VALUES ($1, 'group', $1)", g
            )
        await conn.execute("INSERT INTO principals (id, kind, name) VALUES ($1, 'user', $1)", p)
        # public stands alone; a group that does not exist is accepted (nobody can read it)
        with pytest.raises(_Rollback):
            async with conn.transaction():
                await _refused(conn, ins, "zz-pub-mixed", ["public", "group:finance"])
                await conn.execute(ins, "zz-ghost", ["group:zz-no-such-group"])
                raise _Rollback
        # a rule's groups cannot be renamed or retyped; a member of a required group cannot become a group
        await conn.execute("INSERT INTO group_rules VALUES ($1, $2)", rule, [fa, fb])
        await conn.execute("INSERT INTO group_members VALUES ($1, $2)", fa, p)
        await _refused(conn, "UPDATE principals SET id = $2 WHERE id = $1", fa, fa + "x")
        await _refused(conn, "UPDATE principals SET id = $2 WHERE id = $1", rule, rule + "x")
        await _refused(conn, "UPDATE principals SET kind = 'user' WHERE id = $1", fb)
        await _refused(conn, "UPDATE principals SET kind = 'group' WHERE id = $1", p)
        await conn.execute("DELETE FROM group_rules WHERE group_id = $1", rule)

        # delete race: a rule is inserted (uncommitted) while its group is deleted elsewhere: the delete
        # waits for the lock, then sees the rule and is refused (a rule never requires a deleted group)
        hold = asyncio.Event()

        async def make_rule() -> None:
            async with c1.transaction():
                await c1.execute("INSERT INTO group_rules VALUES ($1, $2)", rule, [fa, fb])
                await hold.wait()

        t1 = asyncio.create_task(make_rule())
        await asyncio.sleep(0.3)
        t2 = asyncio.create_task(c2.execute("DELETE FROM principals WHERE id = $1", fb))
        await asyncio.sleep(0.3)
        assert not t2.done()
        hold.set()
        await t1
        with pytest.raises(asyncpg.PostgresError):
            await asyncio.wait_for(t2, 10)
        assert await conn.fetchval("SELECT count(*) FROM principals WHERE id = $1", fb) == 1
        await conn.execute("DELETE FROM group_rules WHERE group_id = $1", rule)
        await conn.execute("DELETE FROM group_members WHERE member_id = $1", p)

        # an admin PATCH locks the person's row, then writes memberships; a direct insert elsewhere takes
        # the group lock first. NO KEY UPDATE (what the PATCH uses now) does not conflict with the insert's
        # foreign key check: both finish. FOR UPDATE would deadlock: one side is aborted cleanly.
        async def patch_like(lock_mode: str) -> tuple[object, object]:
            async def admin() -> None:
                async with c1.transaction():
                    await c1.fetchrow(f"SELECT 1 FROM principals WHERE id = $1 FOR {lock_mode}", p)
                    await asyncio.sleep(0.6)  # the direct insert has the group lock by now
                    await c1.execute("INSERT INTO group_members VALUES ($1, $2)", fb, p)

            async def direct() -> None:
                await asyncio.sleep(0.2)
                async with c2.transaction():
                    await c2.execute("INSERT INTO group_members VALUES ($1, $2)", fa, p)
                    await asyncio.sleep(0.8)

            r = await asyncio.wait_for(
                asyncio.gather(admin(), direct(), return_exceptions=True), 20
            )
            return r[0], r[1]

        a, d = await patch_like("NO KEY UPDATE")
        assert a is None and d is None
        assert {
            r[0]
            for r in await conn.fetch("SELECT group_id FROM group_members WHERE member_id = $1", p)
        } == {fa, fb}
        await conn.execute("DELETE FROM group_members WHERE member_id = $1", p)
        a, d = await patch_like("UPDATE")
        errors = [x for x in (a, d) if x is not None]
        assert len(errors) == 1 and isinstance(errors[0], asyncpg.DeadlockDetectedError)
        left = {
            r[0]
            for r in await conn.fetch("SELECT group_id FROM group_members WHERE member_id = $1", p)
        }
        assert left in ({fa}, {fb})  # the survivor committed whole; the aborted side left nothing
    finally:
        await c1.close()
        await c2.close()
        await conn.execute("DELETE FROM group_rules WHERE group_id = $1", rule)
        await conn.execute(
            "DELETE FROM group_members WHERE member_id = $1 OR group_id = ANY($2)",
            p,
            [fa, fb, rule],
        )
        await conn.execute("DELETE FROM principals WHERE id = ANY($1)", [p, fa, fb, rule])
