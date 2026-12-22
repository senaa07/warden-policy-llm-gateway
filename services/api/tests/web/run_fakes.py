"""In-process stand-ins for the firewall, content and planner of the web run tests (real Postgres
and Redis, no stack). Not tests themselves."""

from typing import Any

import asyncpg
from warden_api.catalog import catalog_from_rows
from warden_api.content import ContentClient
from warden_api.extractor import Extractor
from warden_api.firewall_client import (
    FirewallClient,
    ResultPosted,
    RunStart,
    ToolCallResult,
    ValueMeta,
)
from warden_api.skills import Selection, Skill
from warden_common.errors import WardenError

CAP = "CAPABILITY-SECRET-TOKEN"
TOOLS = ["mail.search", "mail.send", "rag.search"]
CATALOG = catalog_from_rows(
    [
        {
            "tool_name": "mail.search",
            "description": "search",
            "input_schema": {
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"],
            },
            "risk": "low",
        },
        {
            "tool_name": "rag.search",
            "description": "search documents",
            "input_schema": {
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"],
            },
            "risk": "low",
        },
        {
            "tool_name": "mail.send",
            "description": "send",
            "input_schema": {
                "type": "object",
                "properties": {"to": {"type": "string"}},
                "required": ["to"],
            },
            "risk": "high",
        },
    ]
)
MAIL = Skill("mail", "mail", tuple(TOOLS), ("mail",), "MAIL GUIDE")


class FakeFW(FirewallClient):
    def __init__(self, results: list[ToolCallResult]) -> None:
        super().__init__("http://fw", "s")
        self.results = list(results)
        self.reissued: list[tuple[str, str, str]] = []
        self.reissue_error: WardenError | None = None  # the firewall's refusal
        self.ended: list[str] = []
        self.derived: list[tuple[list[str], str, str, str, str | None]] = []
        self.up = True  # what ready() says (a firewall outage in the queue tests)
        self.pool: Any = (
            None  # the end of a run and, with `audited`, tool_calls rows like the real one
        )
        self.audited: set[str] = set()  # tools whose calls are recorded in tool_calls
        self.rag_out = "v1"  # the manifest value a rag.search result is stored as
        self.readers: dict[str, tuple[str, ...]] = {}  # value id -> effective readers
        self.started: list[str] = []
        self.derive_fails = 0  # the next derive calls raise (a hit failing after its start)

    async def ready(self) -> bool:
        return self.up

    async def reissue_capability(self, run_id: str, agent_id: str, user_id: str) -> str:
        if self.reissue_error is not None:
            raise self.reissue_error
        self.reissued.append((run_id, agent_id, user_id))
        return CAP

    async def start_run(self, run_id: str, agent_id: str, user_id: str, query: str) -> RunStart:
        self.started.append(run_id)
        return RunStart(CAP, "v_query")

    async def end_run(self, run_id: str) -> None:
        self.ended.append(run_id)
        if (
            self.pool is not None
        ):  # the real firewall stamps the end; the status is the api's to write
            await self.pool.execute(
                "UPDATE runs SET ended_at = COALESCE(ended_at, now()) WHERE id = $1", run_id
            )

    async def derive(
        self,
        parents: list[str],
        content: str,
        value_type: str,
        producer_kind: str,
        run_id: str | None = None,
    ) -> str:
        if self.derive_fails:
            self.derive_fails -= 1
            raise WardenError("FIREWALL_UNAVAILABLE", "down", 503)
        self.derived.append((parents, content, value_type, producer_kind, run_id))
        return f"v_lit{len(self.derived)}"

    async def seed_audit(self, *names: str) -> None:
        """The rows the audit calls hang on, once and before a run's cache snapshot: a write to these
        tables is a `tools` change, which correctly refuses a save."""
        await self.pool.execute(
            "INSERT INTO tool_servers (id, name, transport, image_digest, sandbox_profile_id,"
            " owner_id) VALUES ('zz-web-srv', 'zz-web-srv', 'streamable_http', 'sha256:x',"
            " 'tool-readonly', 'sec') ON CONFLICT DO NOTHING"
        )
        for name in names:
            await self.pool.execute(
                "INSERT INTO tool_definitions (id, server_id, tool_name, version, description,"
                " input_schema, definition_sha256, risk) VALUES ($1, 'zz-web-srv', $2, 1, 'd',"
                " '{}', '\\x01', 'low') ON CONFLICT DO NOTHING",
                f"zz-def-{name}",
                name,
            )

    async def toolcall(self, *a: Any, **k: Any) -> ToolCallResult:
        if self.pool is not None and a[2] in self.audited:  # (run_id, step, tool, ...)
            name = a[2]
            await self.pool.execute(  # the value the audit row points at (first run keeps it)
                'INSERT INTO "values" (id, run_id, producer_kind, integrity, confidentiality,'
                " readers, value_type, content_sha256, expires_at, inline_content, content_len)"
                " VALUES ($1, $2, 'tool_output', 'trusted', 'internal', '{public}', 'json',"
                " '\\x00', now() + interval '1 day', '\\x00', 1)"
                " ON CONFLICT DO NOTHING",
                self.rag_out,
                a[0],
            )
            await self.pool.execute(
                "INSERT INTO tool_calls (id, run_id, step_index, tool_definition_id, args_refs,"
                " status, output_value_id) VALUES ($1, $2, $3, $4, '{}', 'succeeded', $5)",
                f"tc_{a[0]}_{a[1]}",
                a[0],
                a[1],
                f"zz-def-{name}",
                self.rag_out,
            )
        return self.results.pop(0)

    async def post_result(
        self,
        tool_call_id: str,
        content: str,
        is_error: bool,
        capability: str,
        chunk_ids: list[str] | None = None,
    ) -> ResultPosted:
        return ResultPosted("succeeded", tool_call_id, self.rag_out)

    async def value_meta(
        self, value_id: str, ref: str | None = None, source: str | None = None
    ) -> ValueMeta:
        return ValueMeta(
            value_id,
            "tool_output",
            "text",
            "untrusted",
            "internal",
            ref=ref or f"${value_id}",
            source=source,
            length=5,
            readers=self.readers.get(value_id, ("alice",)),
        )


class FakeContent(ContentClient):
    def __init__(self, data: dict[str, str]) -> None:
        super().__init__("http://fw", "s")
        self.data = data
        self.expired: set[str] = set()  # values whose content retention removed
        self.default: str | None = None  # text of any value not in `data` (derived literals)

    async def read(
        self,
        value_id: str,
        purpose: str,
        run_id: str | None = None,
        viewer: str | None = None,
        declared: bool = False,
    ) -> str:
        if purpose == "view" and value_id in self.expired:
            raise WardenError("VALUE_EXPIRED", "content expired", 410)
        return (
            self.data[value_id] if self.default is None else self.data.get(value_id, self.default)
        )


class FakeRag:
    async def chunk_ids(self, user_id: str, query: str) -> list[str]:
        return ["c1"]


class NoExtractor(Extractor):
    def __init__(self) -> None:
        pass


async def load_catalog() -> Any:
    return CATALOG


async def select_all(query: str, capability: Any, approved: Any) -> Selection:
    tools = tuple(sorted(set(MAIL.tools) & set(capability) & set(approved)))
    if not tools:
        raise WardenError("NO_SKILL_MATCH", "no skill", 422)
    return Selection((MAIL,), tools, "trigger")


def allowed(vid: str) -> ToolCallResult:
    return ToolCallResult("allowed", tool_call_id="tc", output_value_id=vid)


def call(tool: str, args: dict[str, Any], out: str) -> dict[str, Any]:
    return {"id": f"s_{out}", "op": "call", "tool": tool, "args": args, "out": out}


def answer(*parts: Any) -> dict[str, Any]:
    return {"id": "a1", "op": "answer", "parts": list(parts)}


async def seed_approval(
    pool: asyncpg.Pool,
    run_id: str,
    approval_id: str,
    status: str,
    kind: str = "approver",
    seq: int = 1,
) -> None:
    """The firewall's record of an approval of this run (what the watcher polls). The rows it
    hangs on (tool server/definition, a policy decision) are append-only or shared: fixed ids."""
    await pool.execute(
        "INSERT INTO tool_servers (id, name, transport, image_digest, sandbox_profile_id, owner_id)"
        " VALUES ('zz-web-srv', 'zz-web-srv', 'streamable_http', 'sha256:x', 'tool-readonly', 'sec')"
        " ON CONFLICT DO NOTHING"
    )
    await pool.execute(
        "INSERT INTO tool_definitions (id, server_id, tool_name, version, description, input_schema,"
        " definition_sha256, risk) VALUES ('zz-web-def', 'zz-web-srv', 'mail.send', 1, 'd', '{}',"
        " '\\x01', 'high') ON CONFLICT DO NOTHING"
    )
    tc = f"tc_{approval_id}"
    await pool.execute(
        "INSERT INTO tool_calls (id, run_id, step_index, tool_definition_id, args_refs, status)"
        " VALUES ($1, $2, 1, 'zz-web-def', '{}', 'pending_approval')",
        tc,
        run_id,
    )
    did = await pool.fetchval(
        "INSERT INTO policy_decisions (run_id, tool_call_id, stage, effect, reasons,"
        " policy_bundle_sha, input_sha256, input_redacted, latency_us, chain_seq, row_hash)"
        " VALUES ($1, $2, 'S6', 'require_approval', '{}', '\\x00', '\\x00', '{}', 0, $3, '\\x00')"
        " RETURNING id",
        run_id,
        tc,
        seq,
    )
    await pool.execute(
        "INSERT INTO approvals (id, tool_call_id, decision_id, requested_from, status,"
        " shown_provenance, expires_at, decided_by, decided_at, kind)"
        " VALUES ($1, $2, $3, 'role:approver', $4::approval_status, '{}',"
        " now() + interval '10 minutes', CASE WHEN $4 = 'pending' THEN NULL ELSE 'sec' END,"
        " CASE WHEN $4 = 'pending' THEN NULL ELSE now() END, $5)",
        approval_id,
        tc,
        did,
        status,
        kind,
    )
