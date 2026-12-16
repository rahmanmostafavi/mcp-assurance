# MCP Protocol Compatibility

## Scope

MCP Assurance validates offline JSON-RPC transcript data for two explicitly pinned lifecycle revisions. These checks are deterministic fixture-based checks, not certification of an SDK, server, transport, or deployment.

| Specification revision | Lifecycle profile | Implemented transcript checks | Not established |
|---|---|---|---|
| 2025-11-25 | Stateful initialize / initialized handshake | Initialize request and matching result; protocol version, capabilities and server identity; initialized notification ordering; JSON-RPC request/response correlation; selected `tools/list` response shape | Transport behavior, authorization, streaming and full feature conformance |
| 2026-07-28 | Stateless per-request metadata | Request `_meta` protocol version and client capabilities; rejection of legacy initialize lifecycle messages; result type; selected `tools/list` shape and cache metadata (`ttlMs`, `cacheScope`) | Subscriptions, multi-round-trip requests, authorization, streaming and full feature conformance |

The opt-in live HTTP probe additionally exercises the 2025-11-25 initialize flow and the 2026-07-28 `server/discover` then `tools/list` flow. It remains a narrow read-only check, not a complete transport conformance suite.

## SDK compatibility matrix

The project records exact upstream versions and distinguishes actual automated tests from upstream claims. A version appearing in this table does not imply full protocol certification.

| Official SDK | Pinned upstream release | Official tier / protocol support | MCP Assurance test status |
|---|---|---|---|
| Python | [v2.3.0](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.3.0) | Tier 1; supports 2026-07-28 and legacy interoperability | **Tested:** official in-process Client/Server smoke test for 2025-11-25 and 2026-07-28, plus real ASGI Streamable HTTP probes for legacy session/SSE and stateless JSON modes; runs in the project CI matrix |
| TypeScript | [v2.5.0](https://github.com/modelcontextprotocol/typescript-sdk/releases/tag/v2.5.0) | Tier 1; official SDK list includes 2026-07-28 | **Tested:** stateless `server/discover` and `tools/list` response smoke test against the official TypeScript server package in a dedicated Node.js CI job; not yet end-to-end against the Python probe |
| Go | [v1.9.1](https://github.com/modelcontextprotocol/go-sdk/releases/tag/v1.9.1) | Tier 1; official SDK list includes 2026-07-28 | **Tested:** stateless `server/discover` and `tools/list` response smoke test against the official Go server package in a dedicated Go CI job; not yet end-to-end against the Python probe |
| C# | [v2.4.1](https://github.com/modelcontextprotocol/csharp-sdk/releases/tag/v2.4.1) | Tier 1; official SDK list includes 2026-07-28 | **End-to-end tested:** stateless `server/discover` and `tools/list` against the official ASP.NET Core server on local Kestrel; the Python read-only probe exercises the real SSE response path through a loopback HTTP adapter (TLS is bypassed only in this test) |
| Java | Not pinned | Tier 2 in the official SDK list | Not yet evaluated |

The Python compatibility tests use the SDK's public `Client` and `Server` APIs. The TypeScript fixture runs the official server package's `createMcpHandler` and checks actual stateless JSON responses, headers, result envelopes, cache hints, server identity, and absence of session assignment; it does not yet test the Python probe against a TypeScript-hosted network endpoint. The Go fixture starts the official stateless Streamable HTTP handler on an in-process test server and verifies the same response contract and that no tool handler is invoked. The C# fixture runs the official ASP.NET Core integration on a local Kestrel endpoint, checks the stateless HTTP response contract, and confirms that the tool handler is never called. They verify in-process protocol negotiation and a read-only `tools/list` exchange for both protocol eras, plus live probes against the SDK's ASGI Streamable HTTP server: the 2025-11-25 session/SSE path and the 2026-07-28 stateless JSON path. The stateless integration verifies `server/discover`, `tools/list`, per-request headers, cache metadata, and the absence of session assignment. Bearer authentication is tested with isolated transport fixtures; OAuth and token refresh are not supported.

The CI matrix runs the pinned Python SDK smoke test on Python 3.12 and 3.13 across Ubuntu and Windows. This tests the SDK interoperability fixture in those environments; it does not certify every MCP SDK implementation or transport.

### Criteria for adding an SDK as tested

1. Pin an exact SDK release and record the official repository and release.
2. Use a reproducible fixture or controlled test server; do not contact public MCP services from CI.
3. Exercise the protocol revision and transport actually claimed.
4. Run the test in CI and retain the test provenance.
5. Record unsupported features and distinguish smoke interoperability from conformance certification.

## Versioning policy

- Every protocol-specific rule must name the MCP specification revision it enforces.
- A new revision must not silently change the meaning of an existing revision's checks.
- Backward compatibility is tested with revision-specific fixtures.
- A protocol revision is not marked supported merely because a generic JSON-RPC transcript parses.
- Live checks remain a separate opt-in feature and must use explicit target authorization, safe methods, timeouts, and clear network disclosure.

## References

- [MCP 2025-11-25 specification](https://modelcontextprotocol.io/specification/2025-11-25)
- [MCP 2026-07-28 specification](https://modelcontextprotocol.io/specification/2026-07-28)
- [Official SDK list and tiers](https://modelcontextprotocol.io/specification/2026-07-28/sdk)
- [2026-07-28 specification changelog](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2026-07-28/changelog.mdx)
