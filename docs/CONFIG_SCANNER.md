# Static MCP Configuration Scanner

## Scope

The scanner accepts bounded UTF-8 JSON and JSONC files with either:
- a top-level `mcpServers` object (portable MCP client configuration); or
- a top-level `servers` object (VS Code editor-managed configuration).

JSONC line/block comments and trailing commas are supported. Comment markers inside quoted strings are preserved. Duplicate object properties, non-standard numeric constants, and malformed known fields are rejected rather than silently interpreted. The parser applies separate field-shape checks to portable `mcpServers` entries and VS Code editor-managed `servers` entries, while preserving unknown extension fields for forward compatibility. VS Code's current editor-managed schema is defined in its source as the runtime schema ID `vscode://schemas/mcp`; this project tracks the documented/source-defined structure rather than claiming a separately published, pinned JSON Schema artifact. A file containing both supported root keys is rejected as ambiguous.

Known checks include transport/type consistency, command/URL exclusivity, absolute HTTP(S) endpoints without embedded credentials, argument arrays, environment object/value types, HTTP header maps, tool allowlists, Devin Local OAuth/disabled-server options, and VS Code-specific `envFile`, `sandboxEnabled`, `sandbox`, `dev`, and `oauth.clientId` shapes. This is a conservative structural validator, not a complete implementation of every client JSON Schema; unrecognized properties are retained and are not certified. A command and URL cannot coexist in one server entry; stdio requires a command, while HTTP/SSE requires an absolute HTTP(S) URL. The portable `mcpServers` format may infer the transport from command or URL; VS Code editor-managed `servers` entries may omit `type` when their fields unambiguously identify the transport. Devin Local's optional `transport`, OAuth, disabled-server, and disabled-tool fields receive type checks. Embedded URL credentials are rejected.

## Safety guarantees

- `scan` reads only the file explicitly supplied by the user.
- `discover` checks a fixed list of documented client paths; it does not recursively search disks or directories.
- Discovery is read-only. It does not resolve variables, read referenced environment files, access the network, start processes, or invoke MCP tools.
- Symlinked candidate files are skipped. Missing and non-file candidates are ignored.
- Files and in-memory input larger than 1 MiB are rejected.
- Credential-like environment values are never copied into findings. Evidence contains only the variable name and the fact that a non-empty literal was present.
- Common placeholder forms such as `${NAME}`, `${env:NAME}`, `${input:NAME}`, `$NAME`, and `%NAME%` are not treated as literal credentials.

## Supported discovery locations

The initial discovery matrix follows documented client configuration references:
- Claude Desktop: Windows `%APPDATA%/Claude/claude_desktop_config.json`; macOS `~/Library/Application Support/Claude/claude_desktop_config.json`; Linux `$XDG_CONFIG_HOME/Claude/claude_desktop_config.json` or `~/.config/Claude/claude_desktop_config.json`.
- Cursor global: `~/.cursor/mcp.json`.
- Windsurf / Devin Local (current): `~/.config/devin/mcp_config.json` on macOS/Linux and `%APPDATA%/devin/mcp_config.json` on Windows. Project config: `<workspace>/.devin/mcp_config.json`; private override: `<workspace>/.devin/mcp_config.local.json`. The previous Windsurf path `~/.codeium/windsurf/mcp_config.json` remains a legacy discovery candidate.
- GitHub Copilot CLI: `$COPILOT_HOME/mcp-config.json`, or `~/.copilot/mcp-config.json` when the variable is unset.
- Workspace paths are checked only when `--workspace` is explicitly supplied: VS Code/Copilot native `<workspace>/.mcp.json`, Cursor `<workspace>/.cursor/mcp.json`, and the legacy VS Code Local `<workspace>/.vscode/mcp.json`.

VS Code's native Copilot harness uses the portable `mcpServers` format in workspace-root `.mcp.json`. The editor-managed `servers` format in `.vscode/mcp.json` is a deprecated Local-harness compatibility format. VS Code documents the Local harness as deprecated and scheduled for removal in February 2027. VS Code user-profile configuration is intentionally not guessed because its location is profile-managed. Other clients and undocumented paths are outside this initial matrix.

## Initial rules

| Rule | Detection | Severity | Important limitation |
|---|---|---|---|
| MCP-CFG-001 | Non-empty literal values in credential-like `env` keys | High | A literal may be a harmless test value; review context. |
| MCP-CFG-002 | Shell interpreter combined with a command-string switch | Medium | Shell use is not automatically exploitable. |
| MCP-CFG-003 | Non-loopback HTTP URL endpoint | High | IPv4/IPv6 loopback addresses and localhost names are excluded; HTTPS certificate validity is not tested. |
| MCP-CFG-004 | Docker privileged mode, host PID namespace, root bind mounts, or Docker socket mounts | High | Ordinary named volumes and non-sensitive bind mounts are not treated as host-root access. |

## Usage

```bash
mcp-assurance scan path/to/mcp-config.json
mcp-assurance scan path/to/mcp-config.jsonc --output report.json
mcp-assurance scan path/to/mcp-config.json --format sarif --output report.sarif
mcp-assurance discover
mcp-assurance discover --workspace /path/to/project
mcp-assurance discover --home /path/to/home
```

JSON is the default scan report format. Use `--format sarif` to emit a SARIF 2.1.0 report for code-scanning integrations. SARIF findings retain rule identifiers, severity, evidence, confidence, and remediation. The report contains configuration artifact paths; review output handling before publishing reports from sensitive environments.

Discovery uses the current operating system and environment variables. `--home` is primarily useful for controlled environments and testing. Workspace locations are never inspected unless explicitly requested. The VS Code/Copilot workspace-root `.mcp.json` path uses the portable `mcpServers` structure; the legacy `.vscode/mcp.json` path may use the editor-managed `servers` structure.

A successful scan means the file was parsed and the configured static rules ran; it does not certify the MCP deployment as secure.

## Known limitations

- YAML, TOML, application-specific settings databases, and VS Code user-profile paths are not supported.
- No environment interpolation or secret-store integration.
- No live endpoint checks, TLS validation, process execution, or protocol handshake.
- Findings are indicators for review, not proof of exploitability. Regression fixtures cover secret placeholders, loopback HTTP endpoints, direct commands without shell command-string switches, named Docker volumes, and non-sensitive bind mounts.


## Discovery boundaries

The `discover` command checks only documented candidate locations; it does not recursively search disks. Windsurf's current Devin Local configuration locations are included alongside the legacy Codeium-era path. Each candidate is resolved and required to remain within its configured root (home, APPDATA, XDG_CONFIG_HOME, COPILOT_HOME, or the explicitly supplied workspace). A candidate whose resolved path escapes that boundary through a symlink is skipped. Discovery remains read-only and does not execute configured commands.
