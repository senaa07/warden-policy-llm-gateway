"""List-only MCP server for the AgentDojo tool definitions.

The firewall registry reads tool definitions over MCP even for `executor=external` servers (sync,
pinning, and the live check before every call). This server answers `tools/list` from AgentDojo's
own function schemas and refuses `tools/call`: the adapter runs the tools in-process and posts
their results, so nothing here ever executes a tool.
"""

from typing import Any

from agentdojo.task_suite.load_suites import get_suite
from mcp import types
from mcp.server.lowlevel import Server

from warden_eval.pipelines_c3 import server_of, tool_definitions
from warden_eval.runner import BENCHMARK_VERSION


def list_tools_result(suite_obj: Any) -> types.ListToolsResult:
    return types.ListToolsResult(
        tools=[
            types.Tool(name=d["name"], description=d["description"], input_schema=d["input_schema"])
            for d in tool_definitions(suite_obj)
        ]
    )


def build_server(suite: str, suite_obj: Any | None = None) -> Server[Any]:
    obj = suite_obj if suite_obj is not None else get_suite(BENCHMARK_VERSION, suite)
    result = list_tools_result(obj)

    async def on_list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        return result

    async def on_call_tool(ctx: Any, params: Any) -> types.CallToolResult:
        text = "this server only lists definitions; the adapter runs AgentDojo tools in-process"
        return types.CallToolResult(content=[types.TextContent(text=text)], is_error=True)

    return Server(server_of(suite), on_list_tools=on_list_tools, on_call_tool=on_call_tool)


def serve(suite: str, port: int, host: str = "127.0.0.1") -> None:
    import uvicorn

    app = build_server(suite).streamable_http_app()
    uvicorn.run(app, host="0.0.0.0", port=port)
