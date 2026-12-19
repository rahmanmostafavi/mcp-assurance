import socket

import pytest

from mcp_assurance.live_probe import LiveProbeError, authorize_endpoint


def _resolver_for(*addresses: str):
    return lambda host, port, **kwargs: [
        (
            socket.AF_INET6 if ":" in address else socket.AF_INET,
            socket.SOCK_STREAM,
            6,
            "",
            (address, port),
        )
        for address in addresses
    ]


def test_authorizes_exact_allowlisted_public_hostname() -> None:
    endpoint = authorize_endpoint(
        "https://mcp.example.com/mcp?tenant=demo",
        ("mcp.example.com",),
        resolver=_resolver_for("93.184.216.34"),
    )
    assert endpoint.hostname == "mcp.example.com"
    assert endpoint.url == "https://mcp.example.com"
    assert endpoint.pinned_ip == "93.184.216.34"
    assert endpoint.request_target == "/mcp?tenant=demo"


@pytest.mark.parametrize(
    "url",
    [
        "http://mcp.example.com/mcp",
        "https://user:secret@mcp.example.com/mcp",
        "https://mcp.example.com:8443/mcp",
        "https://mcp.example.com/mcp#fragment",
        "https://[malformed/mcp",
    ],
)
def test_rejects_unsafe_url_shapes(url: str) -> None:
    with pytest.raises(LiveProbeError):
        authorize_endpoint(
            url,
            ("mcp.example.com",),
            resolver=_resolver_for("93.184.216.34"),
        )


def test_rejects_host_not_in_exact_allowlist() -> None:
    with pytest.raises(LiveProbeError, match="exactly match"):
        authorize_endpoint(
            "https://sub.mcp.example.com/mcp",
            ("mcp.example.com",),
            resolver=_resolver_for("93.184.216.34"),
        )


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fc00::1"],
)
def test_rejects_non_global_dns_results(address: str) -> None:
    with pytest.raises(LiveProbeError, match="globally routable"):
        authorize_endpoint(
            "https://mcp.example.com/mcp",
            ("mcp.example.com",),
            resolver=_resolver_for(address),
        )


def test_rejects_hostname_if_any_dns_answer_is_non_global() -> None:
    with pytest.raises(LiveProbeError, match="globally routable"):
        authorize_endpoint(
            "https://mcp.example.com/mcp",
            ("mcp.example.com",),
            resolver=_resolver_for("93.184.216.34", "192.168.1.10"),
        )


def test_rejects_empty_allowlist() -> None:
    with pytest.raises(LiveProbeError, match="exactly match"):
        authorize_endpoint(
            "https://mcp.example.com/mcp",
            (),
            resolver=_resolver_for("93.184.216.34"),
        )


def test_read_only_probe_sends_only_handshake_and_tools_list(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )
    monkeypatch.setattr(live_probe, "authorize_endpoint", lambda url, hosts: endpoint)
    calls = []

    def fake_post(target, payload, **kwargs):
        calls.append((payload, kwargs))
        method = payload["method"]
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fixture", "version": "1.0"},
                },
            }
        if method == "notifications/initialized":
            return None
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": 2,
                "result": {"tools": [{"name": "status", "inputSchema": {"type": "object"}}]},
            }
        raise AssertionError(f"Unexpected method: {method}")

    monkeypatch.setattr(live_probe, "_post_json", fake_post)
    report = live_probe.run_read_only_probe(
        "https://mcp.example.com/mcp",
        ("mcp.example.com",),
    )

    assert [payload["method"] for payload, _ in calls] == [
        "initialize",
        "notifications/initialized",
        "tools/list",
    ]
    assert calls[0][1].get("protocol_version") is None
    assert calls[1][1]["protocol_version"] == "2025-11-25"
    assert calls[2][1]["protocol_version"] == "2025-11-25"
    assert report["target"] == "https://mcp.example.com"
    assert report["tools_discovered"] == 1
    assert report["tools_invoked"] is False
    assert report["configured_credentials_loaded"] is False


def test_read_only_probe_rejects_unexpected_protocol_version(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com/mcp",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )
    monkeypatch.setattr(live_probe, "authorize_endpoint", lambda url, hosts: endpoint)
    monkeypatch.setattr(
        live_probe,
        "_post_json",
        lambda *args, **kwargs: {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "serverInfo": {"name": "fixture", "version": "1.0"},
            },
        },
    )

    with pytest.raises(LiveProbeError, match="2025-11-25"):
        live_probe.run_read_only_probe(
            "https://mcp.example.com/mcp",
            ("mcp.example.com",),
        )


def test_post_json_sends_transport_headers_and_redacts_response_target(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp?access_token=secret",
        "93.184.216.34",
    )
    captured = {}

    class FakeResponse:
        status = 200

        def getheader(self, name, default=None):
            if name == "Content-Type":
                return "application/json"
            return default

        def read(self, size=-1):
            return b'{"jsonrpc":"2.0","id":3,"result":{}}'

    class FakeConnection:
        def __init__(self, target, timeout):
            captured["target"] = target
            captured["timeout"] = timeout

        def request(self, method, target, *, body, headers):
            captured["request"] = (method, target, body, headers)

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", FakeConnection)
    result = live_probe._post_json(
        endpoint,
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        timeout=4,
        max_response_bytes=1024,
        protocol_version="2026-07-28",
        method_header="tools/list",
    )

    assert result == {"jsonrpc": "2.0", "id": 3, "result": {}}
    method, target, _, headers = captured["request"]
    assert method == "POST"
    assert target == "/mcp?access_token=secret"
    assert headers["Accept"] == "application/json, text/event-stream"
    assert headers["MCP-Protocol-Version"] == "2026-07-28"
    assert headers["Mcp-Method"] == "tools/list"


def test_post_json_rejects_oversized_response(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )

    class FakeResponse:
        status = 200

        def getheader(self, name, default=None):
            return "application/json" if name == "Content-Type" else default

        def read(self, size=-1):
            return b"x" * 11

    class FakeConnection:
        def __init__(self, target, timeout):
            pass

        def request(self, *args, **kwargs):
            return None

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", FakeConnection)
    with pytest.raises(LiveProbeError, match="size limit"):
        live_probe._post_json(
            endpoint,
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            timeout=1,
            max_response_bytes=10,
        )


def test_stateless_probe_discovers_then_lists_without_invoking_tools(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )
    monkeypatch.setattr(live_probe, "authorize_endpoint", lambda url, hosts: endpoint)
    calls = []

    def fake_post(target, payload, **kwargs):
        calls.append((payload, kwargs))
        if payload["method"] == "server/discover":
            return {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "supportedVersions": ["2026-07-28"],
                    "capabilities": {"tools": {}},
                    "ttlMs": 0,
                    "cacheScope": "private",
                    "_meta": {
                        "io.modelcontextprotocol/serverInfo": {
                            "name": "fixture",
                            "version": "2.0",
                        }
                    },
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "resultType": "complete",
                "tools": [{"name": "status", "inputSchema": {"type": "object"}}],
                "ttlMs": 30000,
                "cacheScope": "private",
            },
        }

    monkeypatch.setattr(live_probe, "_post_json", fake_post)
    report = live_probe.run_read_only_probe(
        "https://mcp.example.com/mcp",
        ("mcp.example.com",),
        protocol_version="2026-07-28",
    )

    assert [payload["method"] for payload, _ in calls] == ["server/discover", "tools/list"]
    for payload, kwargs in calls:
        metadata = payload["params"]["_meta"]
        assert metadata["io.modelcontextprotocol/protocolVersion"] == "2026-07-28"
        assert metadata["io.modelcontextprotocol/clientCapabilities"] == {}
        assert kwargs["protocol_version"] == "2026-07-28"
    assert calls[0][1]["method_header"] == "server/discover"
    assert calls[1][1]["method_header"] == "tools/list"
    assert report["methods_sent"] == ["server/discover", "tools/list"]
    assert report["server_info"] == {"name": "fixture", "version": "2.0"}
    assert report["tools_invoked"] is False
    assert report["cache_scope"] == "private"


def test_stateless_probe_rejects_server_without_modern_version(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )
    monkeypatch.setattr(live_probe, "authorize_endpoint", lambda url, hosts: endpoint)
    monkeypatch.setattr(
        live_probe,
        "_post_json",
        lambda *args, **kwargs: {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "supportedVersions": ["2025-11-25"],
                "capabilities": {"tools": {}},
                "ttlMs": 0,
                "cacheScope": "private",
            },
        },
    )

    with pytest.raises(LiveProbeError, match="server/discover"):
        live_probe.run_read_only_probe(
            "https://mcp.example.com/mcp",
            ("mcp.example.com",),
            protocol_version="2026-07-28",
        )


def test_stateless_probe_rejects_missing_tools_list_cache_metadata(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )
    monkeypatch.setattr(live_probe, "authorize_endpoint", lambda url, hosts: endpoint)
    responses = iter(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "supportedVersions": ["2026-07-28"],
                    "capabilities": {"tools": {}},
                    "ttlMs": 0,
                    "cacheScope": "private",
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "result": {"resultType": "complete", "tools": []},
            },
        ]
    )
    monkeypatch.setattr(live_probe, "_post_json", lambda *args, **kwargs: next(responses))

    with pytest.raises(LiveProbeError, match="stateless tools/list"):
        live_probe.run_read_only_probe(
            "https://mcp.example.com/mcp",
            ("mcp.example.com",),
            protocol_version="2026-07-28",
        )


def test_legacy_probe_requires_advertised_tools_capability(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )
    monkeypatch.setattr(live_probe, "authorize_endpoint", lambda url, hosts: endpoint)
    monkeypatch.setattr(
        live_probe,
        "_post_json",
        lambda *args, **kwargs: {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "serverInfo": {"name": "fixture", "version": "1.0"},
            },
        },
    )

    with pytest.raises(LiveProbeError, match="tools capability"):
        live_probe.run_read_only_probe(
            "https://mcp.example.com/mcp",
            ("mcp.example.com",),
        )


def test_post_json_decodes_sse_response_and_ignores_notifications(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )

    class FakeResponse:
        status = 200

        def getheader(self, name, default=None):
            return "text/event-stream; charset=utf-8" if name == "Content-Type" else default

        def read(self, size=-1):
            body = (
                b'event: message\r\ndata: {"jsonrpc":"2.0","method":"notifications/message",'
                b'"params":{"level":"info"}}\r\n\r\n'
                b'event: message\r\ndata: {"jsonrpc":"2.0","id":7,"result":{}}\r\n\r\n'
            )
            return body[:size]

    class FakeConnection:
        def __init__(self, target, timeout):
            pass

        def request(self, *args, **kwargs):
            return None

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", FakeConnection)
    result = live_probe._post_json(
        endpoint,
        {"jsonrpc": "2.0", "id": 7, "method": "tools/list"},
        timeout=1,
        max_response_bytes=1024,
    )

    assert result == {"jsonrpc": "2.0", "id": 7, "result": {}}


def test_post_json_rejects_mismatched_sse_response_id(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )

    class FakeResponse:
        status = 200

        def getheader(self, name, default=None):
            return "text/event-stream" if name == "Content-Type" else default

        def read(self, size=-1):
            return b'event: message\ndata: {"jsonrpc":"2.0","id":99,"result":{}}\n\n'

    class FakeConnection:
        def __init__(self, target, timeout):
            pass

        def request(self, *args, **kwargs):
            return None

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", FakeConnection)
    with pytest.raises(LiveProbeError, match="matching JSON-RPC response"):
        live_probe._post_json(
            endpoint,
            {"jsonrpc": "2.0", "id": 7, "method": "tools/list"},
            timeout=1,
            max_response_bytes=1024,
        )


def test_post_json_rejects_duplicate_json_properties(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )

    class FakeResponse:
        status = 200

        def getheader(self, name, default=None):
            return "application/json" if name == "Content-Type" else default

        def read(self, size=-1):
            return b'{"jsonrpc":"2.0","id":7,"id":8,"result":{}}'

    class FakeConnection:
        def __init__(self, target, timeout):
            pass

        def request(self, *args, **kwargs):
            return None

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", FakeConnection)
    with pytest.raises(LiveProbeError, match="duplicate JSON property"):
        live_probe._post_json(
            endpoint,
            {"jsonrpc": "2.0", "id": 7, "method": "tools/list"},
            timeout=1,
            max_response_bytes=1024,
        )


def test_post_json_tracks_legacy_session_id_and_sends_it_on_followup(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )
    session = live_probe.ProbeSession()
    captured_headers = []

    class FakeResponse:
        status = 200

        def getheader(self, name, default=None):
            if name == "Mcp-Session-Id":
                return "session-123"
            if name == "Content-Type":
                return "application/json"
            return default

        def read(self, size=-1):
            return b'{"jsonrpc":"2.0","id":1,"result":{}}'

    class FakeConnection:
        def __init__(self, target, timeout):
            pass

        def request(self, method, target, *, body, headers):
            captured_headers.append(headers)

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", FakeConnection)
    for allow_assignment in (True, False):
        live_probe._post_json(
            endpoint,
            {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            timeout=1,
            max_response_bytes=1024,
            session=session,
            allow_session_assignment=allow_assignment,
        )

    assert session.session_id == "session-123"
    assert "Mcp-Session-Id" not in captured_headers[0]
    assert captured_headers[1]["Mcp-Session-Id"] == "session-123"


def test_post_json_rejects_malformed_session_id(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )

    class FakeResponse:
        status = 200

        def getheader(self, name, default=None):
            if name == "Mcp-Session-Id":
                return "bad\r\nheader"
            if name == "Content-Type":
                return "application/json"
            return default

        def read(self, size=-1):
            return b'{"jsonrpc":"2.0","id":1,"result":{}}'

    class FakeConnection:
        def __init__(self, target, timeout):
            pass

        def request(self, *args, **kwargs):
            return None

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", FakeConnection)
    with pytest.raises(LiveProbeError, match="invalid MCP session"):
        live_probe._post_json(
            endpoint,
            {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            timeout=1,
            max_response_bytes=1024,
            session=live_probe.ProbeSession(),
            allow_session_assignment=True,
        )


def test_delete_session_terminates_only_the_assigned_session(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )
    session = live_probe.ProbeSession("session-123")
    captured = {}

    class FakeResponse:
        status = 204

        def read(self, size=-1):
            return b""

    class FakeConnection:
        def __init__(self, target, timeout):
            pass

        def request(self, method, target, *, headers):
            captured.update(method=method, target=target, headers=headers)

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", FakeConnection)
    status = live_probe._delete_session(
        endpoint,
        session,
        timeout=1,
        max_response_bytes=1024,
        bearer_token="cleanup.token",
    )

    assert status == "terminated"
    assert session.session_id is None
    assert captured["method"] == "DELETE"
    assert captured["headers"]["Mcp-Session-Id"] == "session-123"
    assert captured["headers"]["MCP-Protocol-Version"] == "2025-11-25"
    assert captured["headers"]["Authorization"] == "Bearer cleanup.token"


def test_legacy_probe_reuses_and_closes_server_assigned_session(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )
    monkeypatch.setattr(live_probe, "authorize_endpoint", lambda url, hosts: endpoint)
    session_ids = []
    bearer_tokens = []
    token = "read.only.token"

    def fake_post(target, payload, **kwargs):
        session = kwargs["session"]
        bearer_tokens.append(kwargs["bearer_token"])
        method = payload["method"]
        if method == "initialize":
            assert kwargs["allow_session_assignment"] is True
            session.session_id = "session-123"
            return {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fixture", "version": "1.0"},
                },
            }
        session_ids.append(session.session_id)
        if method == "notifications/initialized":
            return None
        return {
            "jsonrpc": "2.0",
            "id": 2,
            "result": {"tools": [{"name": "status", "inputSchema": {"type": "object"}}]},
        }

    def close_session(target, session, **kwargs):
        assert session.session_id == "session-123"
        assert kwargs["bearer_token"] == token
        session.session_id = None
        return "terminated"

    monkeypatch.setattr(live_probe, "_post_json", fake_post)
    monkeypatch.setattr(live_probe, "_delete_session", close_session)
    report = live_probe.run_read_only_probe(
        "https://mcp.example.com/mcp",
        ("mcp.example.com",),
        bearer_token=token,
    )

    assert session_ids == ["session-123", "session-123"]
    assert report["session_created"] is True
    assert report["session_cleanup"] == "terminated"
    assert report["authorization_headers_sent"] is True
    assert report["configured_credentials_loaded"] is False
    assert token not in str(report)
    assert bearer_tokens == [token, token, token]


def test_post_json_sends_explicit_bearer_token_without_echoing_it(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )
    token = "abc.DEF_123~+/=="
    captured = {}

    class FakeResponse:
        status = 200

        def getheader(self, name, default=None):
            return "application/json" if name == "Content-Type" else default

        def read(self, size=-1):
            return b'{"jsonrpc":"2.0","id":4,"result":{}}'

    class FakeConnection:
        def __init__(self, target, timeout):
            pass

        def request(self, method, target, *, body, headers):
            captured.update(headers)

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", FakeConnection)
    result = live_probe._post_json(
        endpoint,
        {"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
        timeout=1,
        max_response_bytes=1024,
        bearer_token=token,
    )

    assert captured["Authorization"] == f"Bearer {token}"
    assert token not in str(result)


def test_run_probe_rejects_malformed_bearer_token_before_network(monkeypatch) -> None:
    from mcp_assurance import live_probe

    monkeypatch.setattr(
        live_probe,
        "authorize_endpoint",
        lambda *args, **kwargs: pytest.fail("endpoint authorization must not run"),
    )
    with pytest.raises(LiveProbeError, match="Bearer token"):
        live_probe.run_read_only_probe(
            "https://mcp.example.com/mcp",
            ("mcp.example.com",),
            bearer_token="not a valid token",
        )


def test_decode_sse_messages_supports_comments_multiline_data_and_ignored_fields() -> None:
    from mcp_assurance.live_probe import _decode_sse_messages

    raw = (
        b": keepalive\r\n"
        b"id: event-1\r\n"
        b"retry: 1000\r\n"
        b"event: message\r\n"
        b"data: {\r\n"
        b'data: "jsonrpc":"2.0",\r\n'
        b'data: "id":4,"result":{}}\r\n'
        b"\r\n"
        b"event: message\n"
        b'data: {"jsonrpc":"2.0","method":"notifications/message"}\n'
        b"\n"
    )

    assert _decode_sse_messages(raw) == [
        {"jsonrpc": "2.0", "id": 4, "result": {}},
        {"jsonrpc": "2.0", "method": "notifications/message"},
    ]


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (b"data: {not-json}\n\n", "invalid JSON-RPC SSE event"),
        (b"data: []\n\n", "must be a JSON-RPC object"),
        (b"event: endpoint\ndata: /messages/123\n\n", "unsupported SSE event type"),
        (b'data: {"id":1,"id":2}\n\n', "duplicate JSON property"),
        (b"data: \xff\n\n", "invalid UTF-8 SSE response"),
    ],
)
def test_decode_sse_messages_rejects_malformed_or_unsupported_events(
    raw: bytes,
    message: str,
) -> None:
    from mcp_assurance.live_probe import _decode_sse_messages

    with pytest.raises(LiveProbeError, match=message):
        _decode_sse_messages(raw)


def test_decode_sse_messages_ignores_empty_events_and_comment_only_stream() -> None:
    from mcp_assurance.live_probe import _decode_sse_messages

    assert _decode_sse_messages(b": heartbeat\n\ndata: \n\n") == []


@pytest.mark.parametrize(
    ("content_type", "body"),
    [
        ("application/json", b'{"jsonrpc":"2.0","id":true,"result":{}}'),
        (
            "text/event-stream",
            b'event: message\ndata: {"jsonrpc":"2.0","id":true,"result":{}}\n\n',
        ),
    ],
)
def test_post_json_rejects_boolean_response_id_for_integer_request(
    monkeypatch,
    content_type: str,
    body: bytes,
) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )

    class FakeResponse:
        status = 200

        def getheader(self, name, default=None):
            return content_type if name == "Content-Type" else default

        def read(self, size=-1):
            return body

    class FakeConnection:
        def __init__(self, target, timeout):
            pass

        def request(self, *args, **kwargs):
            return None

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", FakeConnection)
    with pytest.raises(LiveProbeError, match="matching JSON-RPC response|mismatched JSON-RPC"):
        live_probe._post_json(
            endpoint,
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            timeout=1,
            max_response_bytes=1024,
        )


def test_post_json_rejects_response_with_both_result_and_error(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )

    class FakeResponse:
        status = 200

        def getheader(self, name, default=None):
            return "application/json" if name == "Content-Type" else default

        def read(self, size=-1):
            return b'{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1,"message":"bad"}}'

    class FakeConnection:
        def __init__(self, target, timeout):
            pass

        def request(self, *args, **kwargs):
            return None

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", FakeConnection)
    with pytest.raises(LiveProbeError, match="exactly one"):
        live_probe._post_json(
            endpoint,
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            timeout=1,
            max_response_bytes=1024,
        )


@pytest.mark.parametrize(
    ("content_type", "body"),
    [
        (
            "application/json",
            b'{"jsonrpc":"2.0","id":9,"result":{"value":NaN}}',
        ),
        (
            "application/json",
            b'{"jsonrpc":"2.0","id":9,"result":{"value":Infinity}}',
        ),
        (
            "text/event-stream",
            b'event: message\ndata: {"jsonrpc":"2.0","id":9,"result":{"value":NaN}}\n\n',
        ),
        (
            "text/event-stream",
            b'event: message\ndata: {"jsonrpc":"2.0","id":9,"result":{"value":-Infinity}}\n\n',
        ),
    ],
)
def test_post_json_rejects_nonstandard_json_constants(
    monkeypatch,
    content_type: str,
    body: bytes,
) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )

    class FakeResponse:
        status = 200

        def getheader(self, name, default=None):
            return content_type if name == "Content-Type" else default

        def read(self, size=-1):
            return body

    class FakeConnection:
        def __init__(self, target, timeout):
            pass

        def request(self, *args, **kwargs):
            return None

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", FakeConnection)
    with pytest.raises(LiveProbeError, match="non-standard JSON constant"):
        live_probe._post_json(
            endpoint,
            {"jsonrpc": "2.0", "id": 9, "method": "tools/list"},
            timeout=1,
            max_response_bytes=1024,
        )


@pytest.mark.parametrize(
    ("content_type", "body"),
    [
        (
            "application/json",
            b'{"jsonrpc":"2.0","id":9,"error":null}',
        ),
        (
            "text/event-stream",
            b'event: message\ndata: {"jsonrpc":"2.0","id":9,"error":null}\n\n',
        ),
    ],
)
def test_post_json_rejects_null_jsonrpc_error_object(
    monkeypatch,
    content_type: str,
    body: bytes,
) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )

    class FakeResponse:
        status = 200

        def getheader(self, name, default=None):
            return content_type if name == "Content-Type" else default

        def read(self, size=-1):
            return body

    class FakeConnection:
        def __init__(self, target, timeout):
            pass

        def request(self, *args, **kwargs):
            return None

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", FakeConnection)
    with pytest.raises(LiveProbeError, match="malformed JSON-RPC error"):
        live_probe._post_json(
            endpoint,
            {"jsonrpc": "2.0", "id": 9, "method": "tools/list"},
            timeout=1,
            max_response_bytes=1024,
        )


@pytest.mark.parametrize("encoding", ["utf-16", "utf-32"])
def test_post_json_rejects_non_utf8_application_json(monkeypatch, encoding: str) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )
    body = '{"jsonrpc":"2.0","id":9,"result":{}}'.encode(encoding)

    class FakeResponse:
        status = 200

        def getheader(self, name, default=None):
            return "application/json" if name == "Content-Type" else default

        def read(self, size=-1):
            return body

    class FakeConnection:
        def __init__(self, target, timeout):
            pass

        def request(self, *args, **kwargs):
            return None

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", FakeConnection)
    with pytest.raises(LiveProbeError, match="invalid JSON response"):
        live_probe._post_json(
            endpoint,
            {"jsonrpc": "2.0", "id": 9, "method": "tools/list"},
            timeout=1,
            max_response_bytes=1024,
        )



@pytest.mark.parametrize(
    ("status", "body", "message"),
    [
        (200, b"", "HTTP 202"),
        (202, b"accepted", "empty body"),
    ],
)
def test_post_json_enforces_notification_http_acknowledgement(
    monkeypatch,
    status: int,
    body: bytes,
    message: str,
) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )

    class FakeResponse:
        def __init__(self) -> None:
            self.status = status

        def getheader(self, name, default=None):
            return default

        def read(self, size=-1):
            return body

    class FakeConnection:
        def __init__(self, target, timeout):
            pass

        def request(self, *args, **kwargs):
            return None

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", FakeConnection)
    with pytest.raises(LiveProbeError, match=message):
        live_probe._post_json(
            endpoint,
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            timeout=1,
            max_response_bytes=1024,
            notification=True,
        )


def test_post_json_accepts_empty_http_202_notification_acknowledgement(monkeypatch) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )

    class FakeResponse:
        status = 202

        def getheader(self, name, default=None):
            return default

        def read(self, size=-1):
            return b""

    class FakeConnection:
        def __init__(self, target, timeout):
            pass

        def request(self, *args, **kwargs):
            return None

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", FakeConnection)
    result = live_probe._post_json(
        endpoint,
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        timeout=1,
        max_response_bytes=1024,
        notification=True,
    )

    assert result is None


@pytest.mark.parametrize(
    ("status", "content_type", "message"),
    [
        (401, "application/json", "HTTP status 401"),
        (200, "text/plain", "content type"),
    ],
)
def test_post_json_rejects_unsupported_transport_responses(
    monkeypatch,
    status: int,
    content_type: str,
    message: str,
) -> None:
    from mcp_assurance import live_probe

    endpoint = live_probe.AuthorizedEndpoint(
        "https://mcp.example.com",
        "mcp.example.com",
        443,
        "/mcp",
        "93.184.216.34",
    )

    class FakeResponse:
        def __init__(self) -> None:
            self.status = status

        def getheader(self, name, default=None):
            return content_type if name == "Content-Type" else default

        def read(self, size=-1):
            return b'{"jsonrpc":"2.0","id":1,"result":{}}'

    class FakeConnection:
        def __init__(self, target, timeout):
            pass

        def request(self, *args, **kwargs):
            return None

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(live_probe, "_PinnedHTTPSConnection", FakeConnection)
    with pytest.raises(LiveProbeError, match=message):
        live_probe._post_json(
            endpoint,
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            timeout=1,
            max_response_bytes=1024,
        )
