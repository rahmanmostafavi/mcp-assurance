"""Interoperability smoke tests against the pinned official MCP Python SDK."""

import pytest
from mcp import Client
from mcp.server import Server, ServerRequestContext
from mcp.types import ListToolsResult, PaginatedRequestParams, Tool


async def _list_tools(
    ctx: ServerRequestContext,
    params: PaginatedRequestParams | None,
) -> ListToolsResult:
    return ListToolsResult(
        tools=[Tool(name="status", input_schema={"type": "object"})],
    )


@pytest.mark.anyio
async def test_official_python_sdk_client_and_server_interoperate_in_both_protocol_eras() -> None:
    server = Server(
        "mcp-assurance-compatibility-fixture",
        version="1.0.0",
        on_list_tools=_list_tools,
    )

    async with Client(server, mode="legacy") as legacy_client:
        assert legacy_client.protocol_version == "2025-11-25"
        legacy_tools = await legacy_client.list_tools()
        assert [tool.name for tool in legacy_tools.tools] == ["status"]

    async with Client(server, mode="auto") as modern_client:
        assert modern_client.protocol_version == "2026-07-28"
        modern_tools = await modern_client.list_tools()
        assert [tool.name for tool in modern_tools.tools] == ["status"]
