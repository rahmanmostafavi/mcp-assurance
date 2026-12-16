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
