"""Exercise the production probe against a local SDK fixture without external network access."""

from __future__ import annotations

import http.client
import socket
import sys

from mcp_assurance import live_probe


def main() -> None:
    port = int(sys.argv[1])
    server_name = sys.argv[2] if len(sys.argv) > 2 else "mcp-assurance-csharp-compatibility-fixture"
    endpoint_path = sys.argv[3] if len(sys.argv) > 3 else "/"
    endpoint = live_probe.AuthorizedEndpoint(
        f"https://mcp.example.com{endpoint_path}",
        "mcp.example.com",
        port,
        endpoint_path,
        "93.184.216.34",
    )

    print(f"Python fixture connection target: 127.0.0.1:{port}")
    with socket.create_connection(("127.0.0.1", port), timeout=2):
        print("Python fixture TCP connection: PASS")

    class LocalHTTPConnection:
        def __init__(self, target, timeout):
            self._connection = http.client.HTTPConnection(
                "127.0.0.1",
                target.port,
                timeout=timeout,
            )

        def request(self, method, target, *, body=None, headers=None):
            request_headers = dict(headers or {})
            request_headers["Host"] = "localhost"
            self._connection.request(method, target, body=body, headers=request_headers)

        def getresponse(self):
            return self._connection.getresponse()

        def close(self):
            self._connection.close()

    live_probe.authorize_endpoint = lambda url, hosts: endpoint
    live_probe._PinnedHTTPSConnection = LocalHTTPConnection

    report = live_probe.run_read_only_probe(
        endpoint.url,
        ("mcp.example.com",),
        protocol_version="2026-07-28",
        timeout=10,
    )

    assert report["protocol_version"] == "2026-07-28"
    assert report["methods_sent"] == ["server/discover", "tools/list"]
    assert report["tools_discovered"] == 1
    assert report["tools_invoked"] is False
    assert report["authorization_headers_sent"] is False
    assert report["server_info"] == {
        "name": server_name,
        "version": "1.0.0",
    }
    print(f"MCP Assurance Python probe ↔ {server_name}: PASS")


if __name__ == "__main__":
    main()
