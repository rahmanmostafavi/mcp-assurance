# MCP Protocol Compatibility

## Scope

MCP Assurance currently validates offline JSON-RPC transcript data for two explicitly pinned lifecycle revisions. These checks are deterministic fixture-based checks, not certification of an SDK, server, transport, or deployment.

| Specification revision | Lifecycle profile | Implemented transcript checks | Not established |
|---|---|---|---|
| 2025-11-25 | Stateful initialize / initialized handshake | Initialize request and matching result; protocol version, capabilities and server identity; initialized notification ordering; JSON-RPC request/response correlation; selected `tools/list` response shape | Transport behavior, SDK interoperability, authorization, streaming and full feature conformance |
| 2026-07-28 | Stateless per-request metadata | Request `_meta` protocol version and client capabilities; rejection of legacy initialize lifecycle messages; result type; selected `tools/list` shape and cache metadata (`ttlMs`, `cacheScope`) | HTTP header requirements, `server/discover` schema, subscriptions, multi-round-trip requests, authorization, streaming and full feature conformance |

## SDK compatibility matrix

<badge not used in docs>

No MCP SDK has been certified or compatibility-tested by this project yet. The CI matrix currently validates MCP Assurance itself on Python 3.12 and 3.13 across Ubuntu and Windows; it does not test the TypeScript, Python, C#, Go, Java, or Kotlin MCP SDKs.

An SDK entry may be marked tested only after:
1. The SDK and exact version are pinned.
2. A reproducible fixture or controlled test server is used.
3. The captured transcript is validated against the declared specification revision.
4. The test is run in CI and its result is recorded with the fixture provenance.

## Versioning policy

- Every protocol-specific rule must name the MCP specification revision it enforces.
- A new revision must not silently change the meaning of an existing revision's checks.
- Backward compatibility is tested with revision-specific fixtures.
- A protocol revision is not marked supported merely because a generic JSON-RPC transcript parses.
- Live checks remain a separate opt-in feature and must use explicit target authorization, safe methods, timeouts, and clear network disclosure.

## References

- [MCP 2025-11-25 specification](https://modelcontextprotocol.io/specification/2025-11-25)
- [MCP 2026-07-28 specification](https://modelcontextprotocol.io/specification/2026-07-28)
- [2026-07-28 specification changelog](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2026-07-28/changelog.mdx)
