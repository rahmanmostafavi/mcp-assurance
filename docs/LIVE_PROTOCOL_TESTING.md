# Opt-in Live MCP Protocol Probe

## Safety contract

The protocol-probe command makes network requests. It is separate from protocol-validate, which remains offline-only.

A probe is refused unless the operator supplies both --allow-network and at least one exact --allow-host value. The target must use HTTPS on port 443, contain no URL credentials or fragment, exactly match an allowlisted hostname, and resolve only to globally routable IP addresses. Wildcards and suffix matching are not supported.

The probe validates every DNS answer and pins the TCP connection to one validated address, while retaining the original hostname for TLS certificate verification and the HTTP Host header. Redirects are not followed. By default, no environment variables or configured MCP credentials are read and no Authorization header is sent. If and only if `--bearer-token-env NAME` is supplied, the named environment variable is read and its value is sent as an HTTPS Bearer Authorization header to the exact allowlisted target. The token is validated, never printed, stored in the report, or loaded from MCP configuration files. OAuth flows are not supported. Any query string explicitly supplied in the target URL is forwarded unchanged, so do not place secrets in it. The report prints only the target origin, not its path or query.

## Requests sent

The probe supports two bounded Streamable HTTP modes. Both send the required Accept media types and accept bounded JSON or server-sent event (SSE) responses. SSE message events are parsed as JSON-RPC and the response ID must match the request.

For the legacy MCP 2025-11-25 flow, it sends exactly:
1. initialize
2. notifications/initialized
3. tools/list

It sends the negotiated MCP-Protocol-Version header after initialization. If the server assigns a Mcp-Session-Id during initialization, the probe validates it, sends it on subsequent requests, and attempts DELETE to close that session after the read-only check. The report records whether a session was created and whether cleanup succeeded, was unsupported, or failed; the identifier itself is never reported. Legacy notification delivery must be acknowledged with HTTP 202 and an empty response body. The probe never sends tools/call, resource or prompt reads, subscriptions, sampling, elicitation, or arbitrary methods.

For stateless MCP 2026-07-28, it first sends server/discover with per-request protocol metadata, the MCP-Protocol-Version header, and Mcp-Method: server/discover. It verifies that the server advertises 2026-07-28 and the tools capability. It then sends tools/list with the same per-request metadata and Mcp-Method: tools/list. It validates the list result discriminator, cache hints, and tool descriptors, and reports server identity from the response _meta when present. No initialize handshake, notification, or session is used.

Each network request has a timeout bounded to 30 seconds (default 5 seconds). Each response is bounded to 1 MiB by default and cannot be configured above 1 MiB. The probe reports discovered tool names and count, but does not invoke them.

The offline transport test suite covers JSON and SSE response envelopes, exact response-ID matching, malformed and duplicate JSON properties, invalid UTF-8, non-standard JSON constants, unsupported media types and HTTP statuses, response-size limits, SSE comments and multiline data, and the legacy HTTP 202/empty-body notification acknowledgement contract. These fixtures exercise the parser and request handling without contacting external servers.

## Usage

Unauthenticated endpoint:

```bash
mcp-assurance protocol-probe https://mcp.example.com/mcp --allow-network --allow-host mcp.example.com
```

For an endpoint requiring a bearer token, read it into an environment variable and explicitly name that variable. Never pass the token value as a command-line argument:

```bash
read -s -p "Bearer token: " MCP_BEARER_TOKEN
echo
export MCP_BEARER_TOKEN
mcp-assurance protocol-probe https://mcp.example.com/mcp --allow-network --allow-host mcp.example.com --bearer-token-env MCP_BEARER_TOKEN
unset MCP_BEARER_TOKEN
```

Stateless protocol revision:

```bash
mcp-assurance protocol-probe https://mcp.example.com/mcp --allow-network --allow-host mcp.example.com --protocol-version 2026-07-28
```

The operator is responsible for ensuring they own the target or have explicit authorization to test it. The allowlist is a technical guardrail, not proof of authorization.

## Limitations

This is a narrowly scoped compatibility probe, not a penetration test or security certification. Bearer authentication is supported only through explicit environment-variable opt-in; OAuth, token refresh, redirects, retries, pagination, and full SDK conformance are not tested. The pinned official Python SDK is exercised separately by in-process compatibility tests and local ASGI Streamable HTTP integration tests for both legacy SSE/session and stateless JSON modes. Only one validated DNS address is used for the connection. A failed probe does not establish that the server is insecure; it may indicate unsupported transport behavior or access policy.
