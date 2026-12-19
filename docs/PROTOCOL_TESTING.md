# Offline MCP Protocol Transcript Validation

## Purpose and trust boundary

\`protocol-validate\` checks a captured MCP JSON-RPC transcript as data. It does not connect to a server, execute a configured command, invoke a tool, or establish that a live implementation is compatible with the MCP specification.

Transcript files use a versioned JSON envelope:

\`\`\`json
{
  "schema_version": 1,
  "messages": [
    {
      "direction": "client",
      "message": {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
          "protocolVersion": "2025-11-25",
          "capabilities": {},
          "clientInfo": {"name": "example-client", "version": "1.0.0"}
        }
      }
    }
  ]
}
\`\`\`

Each entry records the direction and the original JSON-RPC message. Preserve message order.

## Current checks

- Transcript schema version, bounded input size, and duplicate JSON-property rejection.
- JSON-RPC 2.0 version marker.
- Request/notification method and params shape.
- Request ID validity and duplicate outstanding IDs per direction.
- Response ID matching and exactly one of result or error.
- Error response code and message structure.
- Outstanding requests that never receive a response.
- MCP client initialize request and matching server initialization result.
- Required protocolVersion, capabilities, and serverInfo metadata.
- Client notifications/initialized before subsequent client requests.
- Basic `tools/list`, `resources/list`, `resources/templates/list`, and `prompts/list` result structures; required identifiers; duplicate descriptor detection; and selected optional metadata shapes.
- `resources/read` request URIs, text/blob resource content entries, and stateless cache hints.
- `tools/call` non-empty tool names, object arguments, supported result content blocks, and optional `isError`, `structuredContent`, and `_meta` shapes.
- `prompts/get` prompt names, string-valued arguments, message roles, and supported text/image/audio/resource-link/embedded-resource content block shapes.
- Stateless `resources/read` and `prompts/get` complete-result structures.
- Multi Round-Trip Request (MRTR) validation for `tools/call`, `resources/read`, and `prompts/get`: supported `inputRequests`, client capability declarations, `inputResponses` key matching and response shapes, opaque `requestState` echo, fresh retry IDs, original-request matching, and repeated input-required rounds.
- Pagination cursor type checks and repeated-cursor cycle detection for list methods.
- Legacy resource subscription capability checks, URI validation, subscribe/unsubscribe ordering, and server update-notification correlation.
- Stateless `subscriptions/listen` filter validation, acknowledgement ordering and subset checks, subscription-ID correlation, and opted-in resource/list-change notification validation; legacy subscription methods are rejected for the stateless 2026-07-28 profile.
- Stateless `resources/list`, `resources/templates/list`, and `prompts/list` cache-hint validation, including non-negative TTL and public/private cache scope.
- Stateless \`server/discover\` supported-version, capabilities, cache-hint, and optional server-identity structure.
- Stateless \`tools/list\` cache-hint values and non-negative TTL.

The validator returns stable issue codes and message indexes. JSON is the default report format. \`--format text\` emits a concise pass/fail summary with message counts and ordered issue details. \`--format sarif\` emits SARIF 2.1.0 with one rule per issue code, error-level results, the transcript artifact URI, and the zero-based message index in result properties. The report is deterministic for the same transcript content. A failed validation still writes the report before returning exit code 1.

## Usage

\`\`\`bash
mcp-assurance protocol-validate tests/fixtures/protocol-valid.json
mcp-assurance protocol-validate capture.json --output protocol-report.json
mcp-assurance protocol-validate capture.json --format sarif --output protocol-report.sarif
\`\`\`

Exit codes:
- \`0\`: all implemented checks passed.
- \`1\`: one or more protocol issues were found (the JSON or SARIF report is still emitted).
- \`2\`: input validation, unsupported report format, file access, or report writing failed.

## Cross-SDK compatibility

CI exercises the production read-only Python probe against pinned official SDK servers. The stateless 2026-07-28 flow is covered by the Go, C#, TypeScript, and Java fixtures. The Java fixture runs the official Java SDK 2.2.0 modern Servlet server on embedded Tomcat and executes the Python probe against its loopback HTTP endpoint. The test verifies \`server/discover\`, \`tools/list\`, server identity, and that no tool handler was invoked. No public network target is contacted.

The Go and C# test adapters replace DNS authorization and the HTTPS socket only inside the fixture. The TypeScript fixture uses a loopback HTTP bridge. The Java fixture uses local HTTP directly. Request construction and response validation remain in the production Python probe.

## Limitations

This offline validator does not test HTTP routing headers, SSE transport delivery, keep-alives, reconnects, cancellation, progress notifications, full sampling, roots, and elicitation workflows beyond the MRTR request/response envelope, or server execution. Subscription stream messages are validated only when already captured in a transcript. It does not prove that a live server conforms to a particular MCP specification revision. Live protocol testing remains a separate opt-in feature and will require explicit target authorization, bounded timeouts, and process/network safety controls.
