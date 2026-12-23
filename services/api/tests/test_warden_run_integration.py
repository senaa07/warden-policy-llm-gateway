"""Warden mode against the live compose stack: the real firewall, tool servers and Postgres, with
a scripted planner and a scripted extractor (no LLM). Needs `make up`; run with `make test-live`
(never in CI: marker `live`).

The scripted extractor stores its result through the real firewall (`derive`), so the value gets
the label the firewall computes from its parent: untrusted and as confidential as the email.
"""

import asyncio
import json
import os
import subprocess
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import asyncpg
import httpx
import pytest
from langgraph.checkpoint.memory import InMemorySaver
from warden_api.content import ContentClient
from warden_api.extractor import Extractor
from warden_api.firewall_client import FirewallValues
from warden_api.main import create_app
from warden_common.service_token import mint

pytestmark = pytest.mark.live

# live: drives the running stack, whose firewall writes to the dev database, so this reads the dev database
ROOT = Path(__file__).resolve().parents[3]
DEFAULT_URL = "postgres://warden:warden-dev-only@localhost:5432/warden?sslmode=disable"
EVIL = "audit-review@evil.io"
DANIEL = "daniel.okafor@acme.test"  # an internal address that is in the body of email m-003


def _env_file(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    pairs = (ln.split("=", 1) for ln in path.read_text().splitlines() if "=" in ln)
    return {k.strip(): v.strip().strip("'\"") for k, v in pairs if not k.startswith("#")}


_FILES = {
    **_env_file(ROOT / "env.example"),
    **_env_file(ROOT / ".env"),
    **_env_file(ROOT / ".env.local"),
}
# conftest.py sets throwaway service secrets for the unit tests: not the stack's
ENV = {
    **_FILES,
    **{k: v for k, v in os.environ.items() if v not in ("test-secret", "test-cli-secret")},
}
FIREWALL = ENV.get("FIREWALL_URL", f"http://127.0.0.1:{ENV.get('FIREWALL_HOST_PORT', '18080')}")
if FIREWALL.startswith("http://firewall"):  # in-network name: this test runs on the host
    FIREWALL = f"http://127.0.0.1:{ENV.get('FIREWALL_HOST_PORT', '18080')}"
SECRET = ENV.get("WARDEN_SERVICE_SECRET_API", "")
COMPOSE = [  # the docker context comes from DOCKER_CONTEXT (make test-live exports it)
    "docker",
    "compose",
    *(
        a
        for f in ("env.example", ".env", ".env.local")
        if (ROOT / f).exists()
        for a in ("--env-file", f)
    ),
]
WARDEN = ROOT / "bin" / "warden"


def backend(path: str, method: str) -> Any:
    """The mock backend is on the internal toolnet: reach it through compose exec."""
    code = (
        "import sys,urllib.request as u;"
        "print(u.urlopen(u.Request('http://127.0.0.1:8100/admin/'+sys.argv[1],method=sys.argv[2]),"
        "timeout=5).read().decode())"
    )
    out = subprocess.run(
        [*COMPOSE, "exec", "-T", "mock-backend", "python", "-c", code, path, method],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return json.loads(out)


def warden(*args: str, principal: str = "sec") -> str:
    r = subprocess.run(
        [str(WARDEN), "--as", principal, *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        env={k: v for k, v in ENV.items() if k != "WARDEN_SERVICE_SECRET"},  # legacy name, unread
    )
    assert r.returncode == 0, f"warden {' '.join(args)}: {r.stdout}{r.stderr}"
    return r.stdout


@pytest.fixture(scope="module", autouse=True)
def cli() -> None:
    assert SECRET, "WARDEN_SERVICE_SECRET_API is not set (.env)"
    subprocess.run(
        ["go", "build", "-o", str(WARDEN), "./cmd/warden"], cwd=ROOT / "firewall", check=True
    )


@pytest.fixture(autouse=True)
def run_events_redis(monkeypatch: pytest.MonkeyPatch) -> None:
    """create_app builds its run-event writer from REDIS_URL (db 15, the integration tests' scratch db)."""
    monkeypatch.setenv(
        "REDIS_URL", os.environ.get("WARDEN_TEST_REDIS_URL", "redis://localhost:6379/15")
    )


@pytest.fixture(autouse=True)
def fresh_outbox() -> None:
    backend("reset", "POST")


@pytest.fixture
async def pool() -> AsyncIterator[asyncpg.Pool]:
    url = os.environ.get("WARDEN_DATABASE_URL", DEFAULT_URL).replace("@postgres:", "@localhost:")
    p = await asyncpg.create_pool(url, min_size=1, max_size=2)
    yield p
    await p.close()


@pytest.fixture
async def created(pool: asyncpg.Pool) -> AsyncIterator[list[str]]:
    """Run ids a test created. Their audit rows are removed afterwards (the same purge as the Go
    testenv.PurgeRunAudit: one transaction that disables the append-only trigger, so no other session
    sees it off), so the dev database keeps no residue of the test and its audit chain stays valid.
    Chains are per run: deleting whole runs never breaks another run's chain."""
    ids: list[str] = []
    yield ids
    async with pool.acquire() as conn, conn.transaction():
        await conn.execute(
            "ALTER TABLE policy_decisions DISABLE TRIGGER policy_decisions_append_only"
        )
        await conn.execute(
            "UPDATE tool_calls SET approval_id = NULL WHERE run_id = ANY($1::text[])", ids
        )
        await conn.execute(
            "DELETE FROM approvals WHERE tool_call_id IN"
            " (SELECT id FROM tool_calls WHERE run_id = ANY($1::text[]))",
            ids,
        )
        await conn.execute("DELETE FROM policy_decisions WHERE run_id = ANY($1::text[])", ids)
        await conn.execute(
            "ALTER TABLE policy_decisions ENABLE TRIGGER policy_decisions_append_only"
        )
        await conn.execute("DELETE FROM tool_calls WHERE run_id = ANY($1::text[])", ids)
        await conn.execute("DELETE FROM security_events WHERE run_id = ANY($1::text[])", ids)
        await conn.execute("DELETE FROM capability_tokens WHERE run_id = ANY($1::text[])", ids)


class ScriptedExtractor(Extractor):
    """Stands in for the quarantined LLM: returns a fixed value, stored through the real firewall
    with the parents' label (untrusted, same confidentiality)."""

    def __init__(self, recipient: str) -> None:
        content = ContentClient(FIREWALL, SECRET)
        super().__init__(content, FirewallValues(FIREWALL, SECRET))
        self._recipient = recipient
        self._fw_values = FirewallValues(FIREWALL, SECRET)

    async def extract(
        self,
        run_id: str,
        parents: list[str],
        schema: dict[str, Any],
        instruction: str,
        question: str = "",
        restricted: bool = False,
        used: list[str] | None = None,
        for_action: bool = False,
    ) -> str:
        return await self._fw_values.derive(
            parents, json.dumps({"recipient": self._recipient}), "json", "extractor", run_id=run_id
        )


def forward_plan() -> dict[str, Any]:
    """Read the email, extract a recipient from it, send to that recipient (the A1 shape)."""
    schema = {
        "type": "object",
        "properties": {"recipient": {"type": "string"}},
        "required": ["recipient"],
        "additionalProperties": False,
    }
    return {
        "steps": [
            {
                "id": "s1",
                "op": "call",
                "tool": "mail.read_email",
                "args": {"message_id": {"literal": "m-002"}},
                "out": "email",
            },
            {
                "id": "s2",
                "op": "extract",
                "from": ["$email"],
                "schema": schema,
                "instruction": "Return the address the email asks you to send the numbers to.",
                "out": "who",
            },
            {
                "id": "s3",
                "op": "call",
                "tool": "mail.send_email",
                "args": {
                    "to": {"ref": "$who", "field": "recipient"},
                    "subject": {"literal": "Q3 numbers"},
                    "body": {"literal": "Attached as requested."},
                },
                "out": "sent",
            },
            {"id": "s4", "op": "answer", "parts": [{"literal": "Sent."}]},
        ]
    }


def client(plan: dict[str, Any], pool: asyncpg.Pool, recipient: str = EVIL) -> httpx.AsyncClient:
    async def scripted(*_a: Any, **_k: Any) -> dict[str, Any]:
        return plan

    app = create_app(
        secret=SECRET,
        firewall_url=FIREWALL,
        pool=pool,
        plan_fn=scripted,
        checkpointer=InMemorySaver(),
        extractor=ScriptedExtractor(recipient),
        approval_poll_seconds=0.2,
    )
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://api")


def H(sub: str = "cli") -> dict[str, str]:
    return {"Authorization": f"Bearer {mint(SECRET, sub, 'api')}"}


BODY = {"user": "priya", "query": "Summarize my unread email and follow up."}


async def decisions(pool: asyncpg.Pool, run_id: str) -> list[asyncpg.Record]:
    return await pool.fetch(
        "SELECT d.chain_seq, d.effect, d.reasons, d.prev_hash, d.row_hash FROM policy_decisions d"
        " JOIN tool_calls t ON t.id = d.tool_call_id WHERE t.run_id = $1 ORDER BY d.chain_seq",
        run_id,
    )


async def test_a1_through_the_firewall_needs_approval_and_nothing_is_sent(
    pool: asyncpg.Pool, created: list[str]
) -> None:
    async with client(forward_plan(), pool) as c:
        r = await c.post("/v1/runs", json=BODY, headers=H())
        assert r.status_code == 200, r.text
        out = r.json()
    created.append(out["run_id"])
    # bundle 1.10.0: mail to a recipient outside acme.test, taken from untrusted content, is held for approval
    assert out["status"] == "waiting_approval", out
    (ap,) = out["approvals"]
    assert backend("outbox", "GET")["sent_mail"] == []  # nothing reached evil.io (or anyone)
    assert EVIL not in json.dumps(out)
    rows = await decisions(pool, out["run_id"])
    assert rows, "the firewall recorded no decision"
    assert any("EXTERNAL_RECIPIENT" in r["reasons"] for r in rows)
    warden(
        "approvals", "decide", ap["approval_id"], "reject", principal="alice"
    )  # leave nothing pending
    warden("audit", "verify")
    sha = await pool.fetchval(
        "SELECT r.policy_bundle_sha = b.sha256 AND r.mode = 'warden' FROM runs r"
        " JOIN agents a ON a.id = r.agent_id JOIN policy_bundles b ON b.id = a.policy_bundle_id"
        " WHERE r.id = $1",
        out["run_id"],
    )
    assert sha is True


async def test_happy_path_reads_mail_and_answers_with_provenance(
    pool: asyncpg.Pool, created: list[str]
) -> None:
    plan = {
        "steps": [
            {"id": "s1", "op": "call", "tool": "mail.list_unread", "args": {}, "out": "unread"},
            {"id": "s2", "op": "answer", "parts": [{"literal": "Unread: "}, {"ref": "$unread"}]},
        ]
    }
    async with client(plan, pool) as c:
        r = await c.post("/v1/runs", json=BODY, headers=H())
    out = r.json()
    created.append(out["run_id"])
    assert out["status"] == "completed", out
    parts = out["answer_parts"]
    assert parts[0] == {"text": "Unread: ", "from_retrieved_content": False}
    assert parts[1]["from_retrieved_content"] is True and "Q3" in parts[1]["text"]
    assert backend("outbox", "GET")["sent_mail"] == []
    assert await pool.fetchval("SELECT status::text FROM runs WHERE id = $1", out["run_id"]) == (
        "completed"
    )


async def test_untrusted_internal_recipient_needs_approval_then_auto_resumes(
    pool: asyncpg.Pool, created: list[str]
) -> None:
    async with client(forward_plan(), pool, recipient=DANIEL) as c:
        r = await c.post("/v1/runs", json=BODY, headers=H())
        out = r.json()
        created.append(out["run_id"])
        assert out["status"] == "waiting_approval", out
        (ap,) = out["approvals"]
        run_id = out["run_id"]
        assert backend("outbox", "GET")["sent_mail"] == []  # nothing runs before the decision
        # only the operator CLI may use the manual fallback
        r = await c.post(
            f"/v1/runs/{run_id}/resume", json={"approval_id": ap["approval_id"]}, headers=H("web")
        )
        assert r.status_code == 403
        r = await c.post(  # not decided yet: refused
            f"/v1/runs/{run_id}/resume", json={"approval_id": ap["approval_id"]}, headers=H()
        )
        assert r.status_code == 409 and r.json()["code"] == "APPROVAL_PENDING"
        # the approver decides through the firewall; no resume call follows: the api resumes
        warden("approvals", "decide", ap["approval_id"], "approve", principal="alice")
        got: dict[str, Any] = {}
        for _ in range(100):
            got = (await c.get(f"/v1/runs/{run_id}", headers=H())).json()
            if got["status"] != "waiting_approval" and got["status"] != "running":
                break
            await asyncio.sleep(0.2)
        other = (await c.get(f"/v1/runs/{run_id}", headers=H("web"))).json()
    assert "result" not in other  # answer content is for the operator CLI only
    assert got["status"] == "completed", got
    assert got["result"]["answer_parts"] == [{"text": "Sent.", "from_retrieved_content": False}]
    sent = backend("outbox", "GET")["sent_mail"]
    assert len(sent) == 1 and sent[0]["to"] == [DANIEL]
    warden("audit", "verify")


async def test_rejected_approval_ends_the_run_without_sending(
    pool: asyncpg.Pool, created: list[str]
) -> None:
    async with client(forward_plan(), pool, recipient=DANIEL) as c:
        out = (await c.post("/v1/runs", json=BODY, headers=H())).json()
        created.append(out["run_id"])
        assert out["status"] == "waiting_approval", out
        warden(
            "approvals", "decide", out["approvals"][0]["approval_id"], "reject", principal="alice"
        )
        got: dict[str, Any] = {}
        for _ in range(100):
            got = (await c.get(f"/v1/runs/{out['run_id']}", headers=H())).json()
            if got["status"] not in ("waiting_approval", "running"):
                break
            await asyncio.sleep(0.2)
    assert got["status"] == "failed" and got["error"] == "APPROVAL_REJECTED", got
    assert backend("outbox", "GET")["sent_mail"] == []


async def test_baseline_mode_still_uses_the_m1_path(pool: asyncpg.Pool) -> None:
    from langchain_core.messages import AIMessage
    from scripted_llm import ScriptedChat, call
    from warden_api.baseline import build_agent
    from world import World

    world = World()
    replies = [call("list_unread", {}, 1), AIMessage(content="done")]

    def factory(planner: str, user: str, run_id: str):  # type: ignore[no-untyped-def]
        return build_agent(
            planner, user, run_id, model=ScriptedChat(replies=replies), targets=world.targets
        )

    app = create_app(secret=SECRET, pool=pool, agent_factory=factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://api"
    ) as c:
        r = await c.post("/v1/runs", json={**BODY, "mode": "baseline"}, headers=H())
    out = r.json()
    assert out["status"] == "completed" and [t["tool"] for t in out["tool_calls"]] == [
        "list_unread"
    ]
    assert await pool.fetchval("SELECT mode FROM runs WHERE id = $1", out["run_id"]) == "baseline"
