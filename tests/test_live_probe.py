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
    assert endpoint.pinned_ip == "93.184.216.34"
    assert endpoint.request_target == "/mcp?tenant=demo"


@pytest.mark.parametrize(
    "url",
    [
        "http://mcp.example.com/mcp",
        "https://user:secret@mcp.example.com/mcp",
        "https://mcp.example.com:8443/mcp",
        "https://mcp.example.com/mcp#fragment",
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
        "https://mcp.example.com/mcp",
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
    assert calls[0][1].get("include_protocol_version", False) is False
    assert calls[1][1]["include_protocol_version"] is True
    assert calls[2][1]["include_protocol_version"] is True
    assert report["tools_discovered"] == 1
    assert report["tools_invoked"] is False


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
