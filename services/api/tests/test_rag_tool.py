"""rag.search as an executor=external tool: definitions, chunk-id result, citations, extraction."""

import json
import socket
from typing import Any

import httpx
from langgraph.checkpoint.memory import InMemorySaver
from mcp.client import Client
from test_graph import CAP, FakeContent, FakeExtractor, FakeFW, FakePool, Scripted
from warden_api import rag_defs
from warden_api.content import ContentClient
from warden_api.executor import render_answer, without_sources
from warden_api.extractor import NOT_FOUND, Extractor
from warden_api.firewall_client import FirewallClient, FirewallValues, ResultPosted, ToolCallResult
from warden_api.graph import Deps, RunState, build_graph, run_graph
from warden_api.plan.validate import Catalog, CatalogTool
from warden_api.rag_manifest import chunk_values_of, parse_manifest
from warden_api.rag_search import RagError
from warden_api.skills import Selection, Skill

RAG = Skill("rag", "rag", ("rag.search",), ("returns",), "RAG GUIDE")
CATALOG = Catalog(
    {"rag.search": CatalogTool("rag.search", rag_defs.DESCRIPTION, rag_defs.INPUT_SCHEMA, "low")}
)
MANIFEST = [
    {"value_id": "v_c1", "title": "Returns 2026", "uri": "acme://finance/returns-2026"},
    {"value_id": "v_c2", "title": "Budget", "uri": "acme://finance/budget"},
]


async def test_defs_server() -> None:
    # test_defs_server_lists_rag_search_and_refuses_calls
    async with Client(rag_defs.build_server()) as c:
        tools = (await c.list_tools()).tools
        assert [t.name for t in tools] == ["search"]
        assert tools[0].input_schema["required"] == ["query"]
        r = await c.call_tool("search", {"query": "x"})
    assert r.is_error  # nothing here ever searches

    # test_defs_server_accepts_the_firewalls_host_header_only
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv, task = await rag_defs.serve_defs(port, host="127.0.0.1")
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    accept = {"content-type": "application/json", "accept": "application/json, text/event-stream"}
    try:
        async with httpx.AsyncClient() as c:
            url = f"http://127.0.0.1:{port}/mcp"
            ok = await c.post(url, json=body, headers={**accept, "host": f"api:{port}"})
            bad = await c.post(url, json=body, headers={**accept, "host": f"evil.test:{port}"})
    finally:
        await rag_defs.stop_defs(srv, task)
    assert ok.status_code != 421 and bad.status_code == 421

    # test_defs_server_serves_over_http
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv, task = await rag_defs.serve_defs(port, host="127.0.0.1")
    try:
        async with Client(f"http://127.0.0.1:{port}/mcp") as c:
            assert [t.name for t in (await c.list_tools()).tools] == ["search"]
    finally:
        await rag_defs.stop_defs(srv, task)


class RagFW(FakeFW):
    def __init__(self, results: list[ToolCallResult], post: ResultPosted) -> None:
        super().__init__(results)
        self.executors: list[str] = []
        self.posted: list[dict[str, Any]] = []
        self.post = post

    async def toolcall(
        self,
        run_id: str,
        step: int,
        tool: str,
        args: Any,
        capability: str,
        executor: str = "sandbox",
        approval_id: str | None = None,
    ) -> ToolCallResult:
        self.executors.append(executor)
        return await super().toolcall(
            run_id, step, tool, args, capability, executor=executor, approval_id=approval_id
        )

    async def post_result(
        self,
        tool_call_id: str,
        content: str,
        is_error: bool,
        capability: str,
        chunk_ids: list[str] | None = None,
    ) -> ResultPosted:
        self.posted.append(
            {
                "id": tool_call_id,
                "content": content,
                "is_error": is_error,
                "chunks": chunk_ids,
                "cap": capability,
            }
        )
        return self.post


class FakeRag:
    def __init__(self, ids: list[str] | Exception) -> None:
        self.ids = ids
        self.asked: list[tuple[str, str]] = []

    async def chunk_ids(self, user_id: str, query: str) -> list[str]:
        self.asked.append((user_id, query))
        if isinstance(self.ids, Exception):
            raise self.ids
        return self.ids


async def select_rag(query: str, capability: Any, approved: Any) -> Selection:
    return Selection((RAG,), ("rag.search",), "trigger")


def build(
    rag: FakeRag, post: ResultPosted | None = None, data: dict[str, str] | None = None
) -> tuple[Any, Deps, RagFW, RunState]:
    fw = RagFW(
        [ToolCallResult("allowed", tool_call_id="tc1")],
        post or ResultPosted("succeeded", "tc1", "v_manifest"),
    )
    content = FakeContent(data or {})
    plan = {
        "steps": [
            {
                "id": "s1",
                "op": "call",
                "tool": "rag.search",
                "args": {"query": {"literal": "returns"}},
                "out": "hits",
            },
            {"id": "s2", "op": "answer", "parts": [{"ref": "$hits"}]},
        ]
    }

    async def load() -> Any:
        return CATALOG

    deps = Deps(
        fw,
        content,
        FakeExtractor(),
        FakePool(),
        load,
        Scripted([plan]),
        select_rag,
        {"rag": RAG},
        rag=rag,
    )
    inputs: RunState = {
        "run_id": "run_1",
        "agent_id": "a",
        "user_id": "priya",
        "query": "returns",
        "planner": "local",
        "capability_tools": ["rag.search"],
    }
    return build_graph(deps, InMemorySaver()), deps, fw, inputs


async def test_executor_posts_ids_only_and_fails_closed() -> None:
    # test_executor_posts_chunk_ids_not_content
    rag = FakeRag(["c1", "c2"])
    g, deps, fw, inputs = build(rag, data={"v_manifest": json.dumps(MANIFEST)})
    out = await run_graph(g, deps, inputs)
    assert out["status"] == "completed", out
    assert fw.executors == ["external"]
    assert rag.asked == [("priya", "returns")]  # searched as the run's user
    assert fw.posted == [
        {"id": "tc1", "content": "", "is_error": False, "chunks": ["c1", "c2"], "cap": CAP}
    ]

    # test_empty_search_still_posts_an_empty_chunk_list
    g, deps, fw, inputs = build(FakeRag([]), data={"v_manifest": "[]"})
    out = await run_graph(g, deps, inputs)
    assert out["status"] == "completed"
    assert fw.posted[0]["chunks"] == [] and fw.posted[0]["content"] == ""

    # test_search_error_is_posted_as_a_code_and_ends_the_run
    g, deps, fw, inputs = build(FakeRag(RagError("RAG_EMBED_MODEL_MISMATCH")))
    out = await run_graph(g, deps, inputs)
    assert out["status"] == "failed" and out["error_code"] == "RAG_EMBED_MODEL_MISMATCH"
    assert fw.posted == [
        {
            "id": "tc1",
            "content": "RAG_EMBED_MODEL_MISMATCH",
            "is_error": True,
            "chunks": None,
            "cap": CAP,
        }
    ]

    # test_unexpected_search_failure_hides_the_exception_text
    g, deps, fw, inputs = build(FakeRag(RuntimeError("password=hunter2")))
    out = await run_graph(g, deps, inputs)
    assert out["status"] == "failed" and out["error_code"] == "TOOL_ERROR"
    assert "hunter2" not in json.dumps(fw.posted) and "hunter2" not in json.dumps(out, default=str)

    # test_without_a_searcher_the_run_fails_before_any_call
    g, deps, fw, inputs = build(FakeRag([]))
    deps.rag = None
    out = await run_graph(g, deps, inputs)
    assert out["status"] == "failed" and out["error_code"] == "RAG_UNAVAILABLE"
    assert fw.calls == []

    # test_post_result_sends_only_chunk_ids
    seen: list[dict[str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(json.loads(req.content))
        return httpx.Response(
            200, json={"status": "succeeded", "tool_call_id": "tc", "output_value_id": "v"}
        )

    client = FirewallClient("http://fw", "s", transport=httpx.MockTransport(handler))
    await client.post_result("tc", "ignored", False, "cap", chunk_ids=[])
    await client.post_result("tc", "text", True, "cap")
    assert seen == [{"chunk_ids": []}, {"content": "text", "is_error": True}]


class MetaFW:
    """value_meta with the lineage the test sets: only a firewall-set parent list proves a manifest."""

    def __init__(self, parents: dict[str, tuple[str, ...]]) -> None:
        self.parents = parents

    async def value_meta(self, vid: str) -> Any:
        return type("M", (), {"parents": self.parents.get(vid, ())})()


async def test_citations_and_unreadable_manifest_withheld() -> None:
    # test_manifest_shaped_output_without_lineage_has_no_citations
    content = FakeContent({"v_web": json.dumps(MANIFEST)})
    parts = [{"ref": "v_web", "field": None, "from_retrieved_content": True}]
    for fw in (MetaFW({}), MetaFW({"v_web": ("v_c1",)}), None):  # no / partial parents / no client
        (part,) = await render_answer(content, "run_1", parts, fw)
        assert "citations" not in part
        assert part["text"] == json.dumps(MANIFEST)

    # test_answer_has_citations
    content = FakeContent({"v_manifest": json.dumps(MANIFEST)})
    fw = MetaFW({"v_manifest": ("v_c1", "v_c2")})
    parts = [{"ref": "v_manifest", "field": None, "from_retrieved_content": True}]
    (part,) = await render_answer(content, "run_1", parts, fw)
    assert part["citations"] == [
        {"title": "Returns 2026", "uri": "acme://finance/returns-2026"},
        {"title": "Budget", "uri": "acme://finance/budget"},
    ]
    assert "Returns 2026 (acme://finance/returns-2026)" in part["text"]
    assert "v_c1" not in part["text"] and part["from_retrieved_content"] is True
    assert content.purposes == ["answer"]  # the reader-checked path, no bypass

    # test_not_found_answer_has_no_sources
    content = FakeContent(
        {"v_manifest": json.dumps(MANIFEST), "v_a": json.dumps({"answer": NOT_FOUND})}
    )
    fw = MetaFW({"v_manifest": ("v_c1", "v_c2")})
    parts = [
        {"ref": "v_a", "field": "answer", "from_retrieved_content": True},
        {"ref": "v_manifest", "field": None, "from_retrieved_content": True},
    ]
    shown = await render_answer(content, "run_1", parts, fw)
    assert len(shown) == 2 and "citations" in shown[1]
    nf, shown, kept = without_sources(shown, parts)
    assert nf and shown == [{"text": NOT_FOUND, "from_retrieved_content": True}]
    assert kept == parts[:1]

    # only the documents the answer quoted are listed
    content = FakeContent({"v_manifest": json.dumps(MANIFEST)})
    fw = MetaFW({"v_manifest": ("v_c1", "v_c2")})
    parts = [{"ref": "v_manifest", "field": None, "from_retrieved_content": True}]
    shown = await render_answer(content, "run_1", parts, fw)
    (cut,) = without_sources(shown, parts, ["acme://finance/budget"])[1]
    assert cut["citations"] == [{"title": "Budget", "uri": "acme://finance/budget"}]
    assert "returns-2026" not in cut["text"]
    assert without_sources(shown, parts, ["acme://other"])[1] == shown

    # test_answer_of_an_unreadable_manifest_is_withheld
    content = FakeContent({"v_manifest": json.dumps(MANIFEST)})
    content.denied.add("v_manifest")
    parts = [{"ref": "v_manifest", "field": None, "from_retrieved_content": True}]
    (part,) = await render_answer(content, "run_1", parts)
    assert part == {"withheld": "READER_DENIED", "from_retrieved_content": True}


async def test_manifest_parsing_is_strict_and_lookalike_not_expanded() -> None:
    # test_manifest_parsing_is_strict
    text = json.dumps(MANIFEST)
    assert parse_manifest(text) is not None
    for bad in (
        "[]",
        "{}",
        "not json",
        '[{"value_id": "v", "title": "t"}]',
        '[{"value_id": "v", "title": "t", "uri": "u", "x": "y"}]',
        '[{"value_id": 1, "title": "t", "uri": "u"}]',
    ):
        assert parse_manifest(bad) is None
    assert chunk_values_of(text, ["v_c1", "v_c2"]) is not None
    assert chunk_values_of(text, ["v_c1"]) is None  # a lookalike without the lineage
    assert chunk_values_of(text, None) is None

    # test_a_lookalike_manifest_without_lineage_is_not_expanded
    wire = Wire([])
    ex, _ = extractor(wire)
    await ex.extract("run-1", ["v_manifest"], SCHEMA, "why")
    assert wire.reads == [("v_manifest", "extract")]


class Wire:
    def __init__(self, parents: list[str]) -> None:
        self.parents = parents
        self.reads: list[tuple[str, str]] = []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        if req.url.host == "gateway":
            return httpx.Response(200, json={"choices": [{"message": {"content": '{"a": "x"}'}}]})
        if req.url.path.endswith("/content"):
            vid = req.url.path.split("/")[-2]
            self.reads.append((vid, req.url.params["purpose"]))
            body = json.dumps(MANIFEST) if vid == "v_manifest" else f"text of {vid}"
            return httpx.Response(200, content=body.encode())
        if req.url.path == "/v1/values/derive":
            self.last_derive = json.loads(req.content)
            return httpx.Response(201, json={"id": "val-new"})
        vid = req.url.path.rsplit("/", 1)[1]
        return httpx.Response(
            200,
            json={
                "id": vid,
                "run_id": "run-1",
                "parents": self.parents if vid == "v_manifest" else [],
            },
        )


def extractor(wire: Wire) -> tuple[Extractor, httpx.MockTransport]:
    t = httpx.MockTransport(wire)
    ex = Extractor(
        ContentClient("http://firewall:8080", "s", t),
        FirewallValues("http://firewall:8080", "s", t),
        gateway_url="http://gateway:4000",
        key="k",
        transport=t,
    )
    return ex, t


SCHEMA = {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"]}


async def test_extractor_reads_each_chunk_value_through_the_content_path() -> None:
    wire = Wire(["v_c1", "v_c2"])
    ex, _ = extractor(wire)
    await ex.extract("run-1", ["v_manifest"], SCHEMA, "why")
    assert wire.reads == [("v_manifest", "extract"), ("v_c1", "extract"), ("v_c2", "extract")]
    assert wire.last_derive["parents"] == ["v_manifest"]  # labels join through the manifest
