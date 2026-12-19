# MCP Protocol Compatibility

## Scope

MCP Assurance validates offline JSON-RPC transcript data for two explicitly pinned lifecycle revisions. These checks are deterministic fixture-based checks, not certification of an SDK, server, transport, or deployment.

| Specification revision | Lifecycle profile | Implemented transcript checks | Not established |
|---|---|---|---|
| 2025-11-25 | Stateful initialize / initialized handshake | Initialize request and matching result; protocol version, capabilities and server identity; initialized notification ordering; JSON-RPC request/response correlation; `tools/list`, `resources/list`, `resources/templates/list`, and `prompts/list` result arrays; required descriptor identifiers; duplicate detection; selected optional metadata; pagination cursor checks; `resources/read` text/blob content structures; `prompts/get` message/content-block structures; and `tools/call` names, arguments, result content blocks, and optional result metadata; resource subscription capability checks, subscribe/unsubscribe ordering, and `notifications/resources/updated` correlation | Transport behavior, authorization, streaming and full feature conformance |
| 2026-07-28 | Stateless per-request metadata | Request `_meta` protocol version and client capabilities; rejection of legacy initialize lifecycle messages; result type; `tools/list`, `resources/list`, `resources/templates/list`, and `prompts/list` result arrays; required descriptor identifiers; duplicate detection; selected optional metadata; pagination cursor checks; `resources/read` text/blob content structures and cache metadata (`ttlMs`, `cacheScope`); `prompts/get` message/content-block structures; `tools/call` names, arguments, and result content blocks; and MRTR input-required exchanges, capability-gated input requests, response-key matching, opaque state echo, and repeated retries; `subscriptions/listen` filter validation, acknowledgement ordering, subscription-ID correlation, and opted-in notification checks; legacy `resources/subscribe` and `resources/unsubscribe` are rejected | Transport-level stream delivery, reconnects, authorization and full feature conformance |

The opt-in live HTTP probe additionally exercises the 2025-11-25 initialize flow and the 2026-07-28 \`server/discover\` then \`tools/list\` flow. It remains a narrow read-only check, not a complete transport conformance suite.

## SDK compatibility matrix

The project records exact upstream versions and distinguishes actual automated tests from upstream claims. A version appearing in this table does not imply full protocol certification.

| Official SDK | Pinned upstream release | Official tier / protocol support | MCP Assurance test status |
|---|---|---|---|
| Python | [v2.3.0](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.3.0) | Tier 1; supports 2026-07-28 and legacy interoperability | **Tested:** official in-process Client/Server smoke test for 2025-11-25 and 2026-07-28, plus real ASGI Streamable HTTP probes for legacy session/SSE and stateless JSON modes; runs in the project CI matrix |
| TypeScript | [v2.5.0](https://github.com/modelcontextprotocol/typescript-sdk/releases/tag/v2.5.0) | Tier 1; official SDK list includes 2026-07-28 | **End-to-end tested:** official stateless server package with the production Python read-only probe over a local HTTP bridge; no tool invocation; runs in CI |
| Go | [v1.9.1](https://github.com/modelcontextprotocol/go-sdk/releases/tag/v1.9.1) | Tier 1; official SDK list includes 2026-07-28 | **End-to-end tested:** official Go stateless Streamable HTTP server over a local test endpoint; Python read-only probe validates discovery/listing and confirms no tool invocation through a loopback adapter (TLS bypassed only in the fixture) |
| C# | [v2.4.1](https://github.com/modelcontextprotocol/csharp-sdk/releases/tag/v2.4.1) | Tier 1; official SDK list includes 2026-07-28 | **End-to-end tested:** stateless \`server/discover\` and \`tools/list\` against the official ASP.NET Core server on local Kestrel; the Python read-only probe exercises the real SSE response path through a loopback HTTP adapter (TLS is bypassed only in this test) |
| Java | [v2.2.0](https://github.com/modelcontextprotocol/java-sdk/releases/tag/v2.2.0) | Tier 2; modern stateless server for 2026-07-28 | **End-to-end tested:** official Java Servlet server on embedded Tomcat with the production Python read-only probe; local HTTP only; tool invocation counter must remain zero; runs in CI |

The Python SDK is exercised through its public Client/Server APIs and ASGI Streamable HTTP integration tests for both protocol eras. The Go and C# CI jobs start the official SDK server locally and run the actual Python read-only probe against it. The TypeScript and Java CI jobs also invoke the production Python probe against official SDK servers over loopback HTTP. These checks are interoperability smoke tests, not full protocol certification. Loopback adapters bypass TLS only inside the Go and C# fixtures; Java uses local HTTP.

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
- [Official Java SDK v2.2.0 release](https://github.com/modelcontextprotocol/java-sdk/releases/tag/v2.2.0)
