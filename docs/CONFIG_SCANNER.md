# Static MCP Configuration Scanner

## Scope

The scanner accepts bounded UTF-8 JSON and JSONC files with either:
- a top-level `mcpServers` object (portable MCP client configuration); or
- a top-level `servers` object (VS Code editor-managed configuration); or
- a bare top-level server map documented for GitHub Copilot CLI project configuration.

JSONC line/block comments and trailing commas are supported. Comment markers inside quoted strings are preserved. Duplicate object properties, non-standard numeric constants, and malformed known fields are rejected rather than silently interpreted. The parser applies separate field-shape checks to portable `mcpServers` entries and VS Code editor-managed `servers` entries, while preserving unknown extension fields for forward compatibility. VS Code's current editor-managed schema is defined in its source as the runtime schema ID `vscode://schemas/mcp`; this project tracks the documented/source-defined structure rather than claiming a separately published, pinned JSON Schema artifact. A file containing both supported root keys is rejected as ambiguous.

Known checks include transport/type consistency, command/URL exclusivity, absolute HTTP(S) endpoints without embedded credentials, argument arrays, environment object/value types, HTTP header maps, tool allowlists, Devin Local OAuth/disabled-server options, and VS Code-specific `envFile`, stdio-only `sandboxEnabled` and server-level `sandbox`, `inputs` variants and their allowed properties (including optional labels on pick options), `dev.watch` string/string-array shapes, stdio-only `dev.debug` objects (`node` or `debugpy`, with optional `debugpyPath` only for `debugpy`), and remote-only `oauth` fields (`clientId` and `enterpriseManaged`). These checks follow the pinned VS Code runtime schema subset; they do not claim complete schema conformance. Server-level sandboxing and debugger configuration are limited to stdio entries; root sandbox rules remain deny-only. These checks cover documented fields but do not claim complete VS Code schema conformance. This is a conservative structural validator, not a complete implementation of every client JSON Schema; unrecognized properties are retained and are not certified. A command and URL cannot coexist in one server entry; stdio requires a command, while HTTP/SSE requires an absolute HTTP(S) URL. The portable `mcpServers` format may infer the transport from command or URL; VS Code editor-managed `servers` entries may omit `type` when their fields unambiguously identify the transport. GitHub Copilot CLI project files may use a bare server-name map; that profile accepts `type: local` as the CLI's stdio equivalent, without enabling `local` as a generic transport in other formats. Devin Local's optional `transport`, OAuth, disabled-server, and disabled-tool fields receive type checks. Embedded URL credentials are rejected.

The pinned VS Code runtime schema subset is snapshotted at `schemas/vscode-mcp-runtime-subset.schema.json`; its source revision and schema ID are recorded in the file. The snapshot is normalized from VS Code's TypeScript-defined runtime schema and is not represented as a vendor-published standalone JSON Schema.

## Safety guarantees

- `scan` reads only the file explicitly supplied by the user.
- `discover` checks a fixed list of documented client paths; it does not recursively search disks or directories.
- Discovery is read-only. It does not resolve variables, read referenced environment files, access the network, start processes, or invoke MCP tools.
- Symlinked candidate files are skipped. Missing and non-file candidates are ignored.
- Files and in-memory input larger than 1 MiB are rejected.
- Credential-like environment values, including subscription-key names, and sensitive HTTP header values are never copied into findings. Evidence contains only the variable/header name and the fact that a non-empty literal was present. Common credential header names are matched with either hyphens or underscores (for example, `X-API-Key` and `X_API_KEY`); API-token, X-API-token, X-API-secret, and X-auth-key, cloud-provider API-key, AWS session-token, and subscription-key variants are also recognized.
- Literal Devin Local `oauthClientSecret` values are reported without copying the secret into findings; supported environment/file references are not treated as literals.
- Literal credentials in recognized MCP endpoint query parameters are reported by parameter name only; query values are never copied into findings or reports.
- Common placeholder forms such as `${NAME}`, `${env:NAME}`, `${input:NAME}`, `$NAME`, `$env:NAME`, and `%NAME%` are not treated as literal credentials.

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
| MCP-CFG-004 | Docker `run` options before the image that request privileged mode, host PID namespace, root bind mounts, or Docker socket mounts, including supported direct invocations in POSIX shell `-c` wrappers | High | The scanner tracks documented Docker CLI global options before `run` (including context, daemon host, config, and TLS options) and known value-taking `run` options so subsequent options are not mistaken for the image. Unknown global options stop Docker argument analysis conservatively. Arguments after the image are container command arguments and are not interpreted as Docker options. Sensitive Unix mount sources are matched after lexical path normalization (without filesystem or symlink resolution). Ordinary named volumes and non-sensitive bind mounts are not treated as host-root access. Shell parsing is limited to a direct Docker invocation (optionally prefixed by `exec`); compound commands and non-POSIX shells are not inspected. |
| MCP-CFG-005 | Literal values in credential-bearing HTTP headers such as `Authorization`, `X-API-Key`, `X-Goog-Api-Key`, and `Ocp-Apim-Subscription-Key` | High | Only known credential-bearing header names are checked; values are always redacted. |
| MCP-CFG-006 | RFC 1918, IPv6 ULA, or link-local IP literals used as MCP endpoints | Medium | Only RFC 1918, IPv6 ULA, and link-local ranges are flagged; documentation/reserved ranges and DNS names are not resolved. Internal endpoints may be intentional and require review. |
| MCP-CFG-007 | Non-empty literal Devin Local `oauthClientSecret` values | High | Supported `${env:VAR}` and `${file:/path}` references are excluded; the value is always redacted. |
| MCP-CFG-008 | Non-empty literal values in recognized credential query parameters such as `api_key`, `x-api-key`/`x_api_key`, `x-auth-token`/`x_auth_token`, `cookie`, `access_token`, and `client_secret` | High | Only a conservative list of parameter names is checked; values and URL query contents are not included in evidence. |
| MCP-CFG-009 | Non-empty literal values supplied to recognized long command-line options such as `--api-key`, `--token`, `--password`, and `--client-secret` | High | Only recognized long-option names are checked; option values are never included in evidence. |
| MCP-CFG-010 | Non-empty literal credential-like values passed to Docker `-e`/`--env` options, including direct Docker commands and supported POSIX shell `-c` wrappers | High | Shell parsing is limited to a direct Docker invocation at the start of the command (optionally prefixed by `exec`); shell pipelines, compound commands, and non-POSIX shells are not inspected. Variable values are never included in evidence. |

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
- No live endpoint checks, DNS resolution, TLS validation, process execution, or protocol handshake.
- Findings are indicators for review, not proof of exploitability. Regression fixtures cover secret placeholders, loopback HTTP endpoints, direct commands without shell command-string switches, named Docker volumes, and non-sensitive bind mounts.


## Discovery boundaries

The `discover` command checks only documented candidate locations; it does not recursively search disks. Windsurf's current Devin Local configuration locations are included alongside the legacy Codeium-era path. Each candidate is resolved and required to remain within its configured root (home, APPDATA, XDG_CONFIG_HOME, COPILOT_HOME, or the explicitly supplied workspace). A candidate whose resolved path escapes that boundary through a symlink is skipped. Discovery remains read-only and does not execute configured commands.

## Client format references and schema status

The following vendor references were reviewed on 2026-12-15. These are documentation-derived validation profiles, not claims of complete runtime compatibility.

| Client / format | Documented root and notable fields | Schema availability in this project |
|---|---|---|
| Claude Desktop | `mcpServers`; local `command`, `args`, and `env` | No standalone vendor JSON Schema located; structural checks use published examples and field documentation. |
| Cursor | `mcpServers`; stdio `command`/`args`/`env`, remote `url`/`headers` | No standalone vendor JSON Schema located; structural checks follow Cursor's published configuration guide. |
| GitHub Copilot CLI | `mcpServers`; command-based entries, remote transport fields, `tools`, and environment expansion | Official field documentation is available; no downloadable standalone schema was identified in the reviewed reference. |
| VS Code / Copilot native | Portable `mcpServers` in workspace `.mcp.json` or Copilot user `mcp-config.json` | Uses the portable format; do not confuse it with the editor-managed `servers` format. |
| VS Code editor-managed | `servers`, optional root `inputs` and `sandbox`; stdio and remote entry variants | VS Code defines a runtime schema at `vscode://schemas/mcp` in its source. This is not currently vendored as a pinned JSON Schema file here. |
| Devin Local (current Windsurf successor) | `mcpServers`; stdio `command`/`args`/`env`, remote `url`/`transport`/`headers`, OAuth and disabled-server options | Official field reference is available; no standalone downloadable JSON Schema was identified. The legacy Windsurf config path remains a discovery compatibility target. |

References:
- Claude Desktop configuration example: https://modelcontextprotocol.io/docs/develop/build-server
- Cursor MCP configuration guide: https://cursor.com/guides/coding-agent-mcp
- GitHub Copilot CLI configuration: https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference
- VS Code MCP configuration reference: https://code.visualstudio.com/docs/agents/reference/mcp-configuration
- VS Code runtime schema implementation: https://github.com/microsoft/vscode/blob/main/src/vs/workbench/contrib/mcp/common/mcpConfiguration.ts
- Devin Local / Windsurf MCP configuration: https://docs.devin.ai/cli/extensibility/mcp/configuration

A profile is considered documentation-reviewed only. It is not marked schema-certified unless a stable, machine-readable schema is pinned and conformance tests are run against that exact artifact. Client application versions are not inferred from the date on which documentation was reviewed.


GitHub Copilot CLI also supports workspace-level `.github/mcp.json` in addition to
workspace-root `.mcp.json` and the user-level `mcp-config.json`. Its project files may
use either the `mcpServers` root or a bare server-name map. The parser accepts both
documented forms and recognizes `type: local` only in the bare Copilot project format.
Discovery checks `.github/mcp.json` only when an explicit workspace is supplied; it
remains read-only and applies the same resolved-path boundary checks as every other
candidate.


## Versioned parser profile registry

Every parsed document now carries a stable `profile_id`, a `profile_revision`, and a
`profile_status`. These fields describe the parser's selected format and the provenance
of its validation rules; they are not a client-version compatibility certification.

| Parser format | Profile ID | Revision | Status |
|---|---|---|---|
| `mcpServers` | `portable-mcpservers` | `unversioned` | Documentation-reviewed; the portable format has no single vendor schema revision. |
| `servers` | `vscode-editor-managed` | `0695d91131628a77143182333b5bf2a7a57245f4` | Source-pinned to VS Code's runtime schema implementation; the complete schema is not yet vendored or fully enforced. |
| Copilot bare map | `copilot-cli-bare` | `documentation-reviewed-2026-12-16` | Documentation-reviewed; no standalone pinned JSON Schema is claimed. |

The VS Code profile revision is the immutable upstream commit containing
`mcpServerSchema`. That implementation defines the `vscode://schemas/mcp` runtime
schema, including root-level `servers`, `inputs`, and `sandbox`, and stdio/remote
server variants. This repository currently records the source identity but does not
claim complete conformance: full schema snapshot import, validation of all root and
nested fields, and automated upstream-drift review remain release work.

Profile metadata is available on the parsed `ConfigDocument`. The parser continues
to treat configuration as data: it does not resolve variables, read env files, or
execute server commands.

 
## VS Code editor-managed root schema checks

The editor-managed `servers` profile validates the documented root-level
`inputs` and `sandbox` sections and preserves them on `ConfigDocument`.
Input definitions support `promptString`, `pickString`, and `command`, including
unique IDs, required descriptions/options, and documented value shapes. Root sandbox
rules are restricted to deny rules; server-level sandbox rules additionally allow
`filesystem.allowWrite` and `network.allowedDomains`. Unknown sandbox sections or
scope-inappropriate allow rules are rejected. The portable `mcpServers` format rejects
these editor-only root sections rather than silently ignoring them.

This is a focused implementation of the documented root and sandbox structures, not
a claim of complete VS Code schema conformance. Development-mode internals and every
vendor-specific extension remain outside the strict schema subset.
