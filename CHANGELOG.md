# Changelog

All notable user-visible changes to MCP Assurance are documented here.

This project is in early development. Until the first published release, changes are grouped under `Unreleased`. Version `0.1.0` in package metadata is the current development version, not a promise of API or CLI stability.

## Unreleased

### Added
- Docker risk checks skip values consumed by value-taking run options, preventing option values from being misclassified as independent security flags.
- Static CLI credential detection no longer treats a following long option as the missing value of a credential option.
- Credential detection for recognized long CLI options now handles literal values beginning with a hyphen, while keeping the value redacted in every report.
- Docker security checks recognize `run` after documented global CLI options such as `--context`, `--host`, `--config`, and TLS flags; unknown global options stop analysis conservatively.
- Docker `run` option parsing recognizes additional value-taking flags, preventing host-risk and literal environment-credential checks from stopping early.
- Docker host-access detection normalizes Unix bind-mount source paths lexically, catching dot-segment, trailing-slash, and repeated-leading-slash variants without resolving filesystem paths or symlinks.
- Static configuration scanning recognizes explicitly enabled Docker `--privileged` boolean values and ignores explicitly disabled values.
- Static configuration scanning detects Docker privileged mode, host PID namespace, and sensitive host mounts when a direct Docker invocation is wrapped by supported POSIX shells using `-c`.
- Static configuration scanning detects literal credentials in Docker environment options inside direct `sh`, `bash`, and `zsh` `-c` wrappers when Docker is the command (optionally via `exec`); shell command strings are parsed without execution.
- Static configuration scanning detects literal credential values passed through Docker `-e` and `--env` options without disclosing the values in reports.
- Static configuration scanning detects literal credentials passed through recognized long command-line options, while redacting argument values from all reports.
- Static configuration scanning recognizes additional credential-bearing endpoint query parameters, including `X-API-Key`, `X-Auth-Token`, `X-Access-Token`, `Proxy-Authorization`, `Cookie`, and `Set-Cookie`, with values redacted from findings and reports.
- Credential query parameter matching accepts both hyphenated and underscored spellings for common `X-*` and proxy/cookie header names.
- Environment-variable credential detection includes subscription-key names, with literal values redacted from findings and reports.
- PowerShell `$env:NAME` references are recognized as placeholders and are not misreported as hard-coded credentials.
- Credential-bearing HTTP header matching accepts both hyphenated and underscored spellings for common API-key, token, proxy-authorization, and cookie names. The scanner also recognizes API-token, X-API-token, X-API-secret, and X-auth-key, cloud-provider API-key, AWS session-token, and subscription-key variants in headers and endpoint query parameters.
- Static configuration scanning detects literal credentials in recognized MCP endpoint query parameters and redacts their values from findings and reports.
- Static MCP configuration assessment for supported portable and VS Code JSON/JSONC configuration shapes, with evidence-backed findings and credential redaction.
- Static configuration scanning detects literal Devin Local OAuth client secrets, redacts their values, and recognizes supported environment/file references.
- Deterministic JSON, SARIF 2.1.0, and self-contained HTML reports for configuration assessments.
- Offline MCP JSON-RPC transcript validation for the pinned 2025-11-25 legacy and 2026-07-28 stateless protocol profiles, including selected lifecycle, descriptor, pagination, resource, prompt, tool-call, multi-round-trip, and subscription checks.
- Explicit opt-in, read-only HTTPS protocol probing with exact host allowlists, validated public DNS pinning, bounded requests and responses, optional explicit bearer-token environment input, and legacy session cleanup attempts.
- Offline inventory snapshots and drift comparisons for tools, resources, prompts, and capabilities.
- Versioned JSON policy gates and reusable GitHub Actions integration.
- Python SDK interoperability tests and CI fixtures for the pinned Python, TypeScript, Go, C#, and Java SDK versions.
- Windows Tkinter desktop preview for local configuration assessment, evidence inspection, and JSON, SARIF, or HTML report export; includes severity filtering (All, Critical, High, Medium, Low, Info) and case-insensitive text search across finding metadata, evidence, and remediation.
- Desktop assessment summary now shows total findings and the currently visible count, updating as severity and text filters change.
- Desktop keyboard shortcuts for opening configurations (Ctrl+O), running assessments (Ctrl+R or F5), exporting reports (Ctrl+E), and copying selected finding details (Ctrl+C).
- Desktop findings table supports interactive column sorting; severity sorting places Critical through Info in risk order.

### Security and reliability
- Added dependency vulnerability auditing and CodeQL analysis to CI.
- Added deterministic transport fixtures for JSON and SSE response handling, malformed payload rejection, response limits, and legacy notification acknowledgements.
- Documented safety boundaries and limitations for static scanning, offline validation, inventory snapshots, and live probing.
- Desktop findings filtering preserves source finding indices so selected rows open the correct details.

### Known limitations
- The project is not a security certification tool and passing checks do not prove an MCP deployment is secure.
- Offline transcript validation checks captured messages; it does not establish full transport or SDK conformance.
- The live probe is deliberately read-only and narrow. It does not invoke tools or test arbitrary MCP methods.
- Inventory snapshots are offline and fixture-driven; they do not discover live server state.
- The desktop application is an early-development preview, not a stable release or installer. Planned Enterprise capabilities are not implemented.
