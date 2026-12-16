"""Interoperability smoke tests against the pinned official MCP Python SDK."""

import json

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


def test_live_probe_interoperates_with_official_python_sdk_streamable_http(monkeypatch) -> None:
    import anyio
    import httpx2
    from anyio.from_thread import start_blocking_portal
    from mcp.server.transport_security import TransportSecuritySettings

    from mcp_assurance import live_probe

    server = Server(
        "mcp-assurance-http-fixture",
        version="1.0.0",
        on_list_tools=_list_tools,
    )
    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )
    app = server.streamable_http_app(
        stateless_http=False,
        json_response=False,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    async def serve(*, task_status):
        stop_event = anyio.Event()
        async with server.session_manager.run():
            client = httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=app),
                base_url=endpoint.url,
            )
            task_status.started((client, stop_event))
            await stop_event.wait()
            await client.aclose()

    class ASGIResponse:
        def __init__(self, response):
            self.status = response.status_code
            self._response = response

        def getheader(self, name, default=None):
            return self._response.headers.get(name, default)

        def read(self, size=-1):
            return self._response.content[:size]

    with start_blocking_portal() as portal:
        future, (client, stop_event) = portal.start_task(serve)

        class ASGIConnection:
            def __init__(self, target, timeout):
                self.response = None

            def request(self, method, target, *, body=None, headers=None):
                async def send_request():
                    return await client.request(
                        method,
                        target,
                        content=body,
                        headers=headers,
                    )

                self.response = portal.call(send_request)

            def getresponse(self):
                return ASGIResponse(self.response)

            def close(self):
                return None

        monkeypatch.setattr(live_probe, "authorize_endpoint", lambda url, hosts: endpoint)
        monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", ASGIConnection)
        try:
            report = live_probe.run_read_only_probe(
                "https://mcp.example.com/mcp",
                ("mcp.example.com",),
                timeout=2,
            )
        finally:
            portal.call(stop_event.set)
            future.result()

    assert report["protocol_version"] == "2025-11-25"
    assert report["session_created"] is True
    assert report["session_cleanup"] in {"terminated", "unsupported", "already_closed"}
    assert report["tools_discovered"] == 1
    assert report["tools_invoked"] is False



def test_stateless_live_probe_interoperates_with_official_python_sdk_http(monkeypatch) -> None:
    import anyio
    import httpx2
    from anyio.from_thread import start_blocking_portal
    from mcp.server.transport_security import TransportSecuritySettings

    from mcp_assurance import live_probe

    server = Server(
        "mcp-assurance-stateless-http-fixture",
        version="1.0.0",
        on_list_tools=_list_tools,
    )
    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )
    app = server.streamable_http_app(
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    async def serve(*, task_status):
        stop_event = anyio.Event()
        async with server.session_manager.run():
            client = httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=app),
                base_url=endpoint.url,
            )
            task_status.started((client, stop_event))
            await stop_event.wait()
            await client.aclose()

    class ASGIResponse:
        def __init__(self, response):
            self.status = response.status_code
            self._response = response

        def getheader(self, name, default=None):
            return self._response.headers.get(name, default)

        def read(self, size=-1):
            return self._response.content[:size]

    sent_messages = []

    with start_blocking_portal() as portal:
        future, (client, stop_event) = portal.start_task(serve)

        class ASGIConnection:
            def __init__(self, target, timeout):
                self.response = None

            def request(self, method, target, *, body=None, headers=None):
                async def send_request():
                    return await client.request(
                        method,
                        target,
                        content=body,
                        headers=headers,
                    )

                self.response = portal.call(send_request)
                sent_messages.append(
                    {
                        "method": method,
                        "headers": dict(headers or {}),
                        "body": json.loads(body) if body else None,
                        "status": self.response.status_code,
                        "session_id": self.response.headers.get("mcp-session-id"),
                    }
                )

            def getresponse(self):
                return ASGIResponse(self.response)

            def close(self):
                return None

        monkeypatch.setattr(live_probe, "authorize_endpoint", lambda url, hosts: endpoint)
        monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", ASGIConnection)
        try:
            report = live_probe.run_read_only_probe(
                "https://mcp.example.com/mcp",
                ("mcp.example.com",),
                protocol_version="2026-07-28",
                timeout=2,
            )
        finally:
            portal.call(stop_event.set)
            future.result()

    assert [item["body"]["method"] for item in sent_messages] == [
        "server/discover",
        "tools/list",
    ]
    assert all(item["status"] == 200 for item in sent_messages)
    assert all(item["session_id"] is None for item in sent_messages)
    assert sent_messages[0]["headers"]["Mcp-Method"] == "server/discover"
    assert sent_messages[1]["headers"]["Mcp-Method"] == "tools/list"
    assert all(
        item["headers"]["MCP-Protocol-Version"] == "2026-07-28"
        for item in sent_messages
    )
    assert report["protocol_version"] == "2026-07-28"
    assert report["server_info"] == {
        "name": "mcp-assurance-stateless-http-fixture",
        "version": "1.0.0",
    }
    assert report["tools_discovered"] == 1
    assert report["tools_invoked"] is False
    assert report["authorization_headers_sent"] is False
    assert report["cache_scope"] in {"public", "private"}
