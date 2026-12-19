"""In-process stand-ins for the firewall, content and planner of the web run tests (real Postgres
and Redis, no stack). Not tests themselves."""

from typing import Any

from warden_api.catalog import catalog_from_rows
from warden_api.content import ContentClient
from warden_api.extractor import Extractor
from warden_api.firewall_client import FirewallClient, RunStart, ToolCallResult, ValueMeta
from warden_api.skills import Selection, Skill
from warden_common.errors import WardenError

CAP = "CAPABILITY-SECRET-TOKEN"
TOOLS = ["mail.search", "mail.send"]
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

    async def ready(self) -> bool:
        return self.up

    async def reissue_capability(self, run_id: str, agent_id: str, user_id: str) -> str:
        if self.reissue_error is not None:
            raise self.reissue_error
        self.reissued.append((run_id, agent_id, user_id))
        return CAP

    async def start_run(self, run_id: str, agent_id: str, user_id: str, query: str) -> RunStart:
        return RunStart(CAP, "v_query")

    async def end_run(self, run_id: str) -> None:
        self.ended.append(run_id)

    async def derive(
        self,
        parents: list[str],
        content: str,
        value_type: str,
        producer_kind: str,
        run_id: str | None = None,
    ) -> str:
        self.derived.append((parents, content, value_type, producer_kind, run_id))
        return f"v_lit{len(self.derived)}"

    async def toolcall(self, *a: Any, **k: Any) -> ToolCallResult:
        return self.results.pop(0)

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
            readers=("alice",),
        )


class FakeContent(ContentClient):
    def __init__(self, data: dict[str, str]) -> None:
        super().__init__("http://fw", "s")
        self.data = data

    async def read(
        self,
        value_id: str,
        purpose: str,
        run_id: str | None = None,
        viewer: str | None = None,
    ) -> str:
        return self.data[value_id]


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
