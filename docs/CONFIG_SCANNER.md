# Static MCP Configuration Scanner

## Scope

The scanner accepts bounded UTF-8 JSON and JSONC files with either:
- a top-level `mcpServers` object (portable MCP client configuration, including Claude Desktop-style configurations); or
- a top-level `servers` object (VS Code editor-managed configuration).

JSONC line/block comments and trailing commas are supported. Comment markers inside quoted strings are preserved. Duplicate object properties and non-standard numeric constants are rejected rather than silently interpreted. These formats are detected independently. A file containing both keys is rejected as ambiguous.

This is not a claim of complete support for every client-specific extension, configuration location, or variable syntax.

## Safety guarantees

- The scanner reads only the file explicitly supplied by the user.
- It does not discover files automatically, resolve variables, read referenced environment files, access the network, start processes, or invoke MCP tools.
- Files and in-memory input larger than 1 MiB are rejected.
- Credential-like environment values are never copied into findings. Evidence contains only the variable name and the fact that a non-empty literal was present.
- Common placeholder forms such as `${NAME}`, `${env:NAME}`, `${input:NAME}`, `$NAME`, and `%NAME%` are not treated as literal credentials.
- JSON/JSONC parsing is performed as data parsing only; no command or server definition is executed.

## Initial rules

| Rule | Detection | Severity | Important limitation |
|---|---|---|---|
| MCP-CFG-001 | Non-empty literal values in credential-like `env` keys | High | A literal may be a harmless test value; review context. |
| MCP-CFG-002 | Shell interpreter combined with a command-string switch | Medium | Shell use is not automatically exploitable; the rule highlights composition/injection risk. |
| MCP-CFG-003 | Non-loopback HTTP URL endpoint | High | Loopback HTTP is excluded; HTTPS certificate validity is not tested. |
| MCP-CFG-004 | Docker arguments including privileged or host-level access patterns | High | Only explicit argument patterns are checked; aliases and wrapper scripts are not resolved. |

## Usage

```bash
mcp-assurance scan path/to/mcp-config.json
mcp-assurance scan path/to/mcp-config.jsonc --output report.json
```

The report is JSON. A successful scan means the file was parsed and the configured static rules ran; it does not certify the MCP deployment as secure.

## Known limitations

- YAML, TOML, and application-specific settings databases are not supported.
- No automatic path discovery.
- No environment interpolation or secret-store integration.
- No live endpoint checks, TLS validation, process execution, or protocol handshake.
- Findings are indicators for review, not proof of exploitability.
