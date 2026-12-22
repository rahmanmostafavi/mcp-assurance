# MCP Assurance

**Security assessment, protocol testing, and integrity monitoring for Model Context Protocol (MCP) environments.**

MCP Assurance is an open-source security engineering toolkit for assessing MCP deployments. It is designed to produce explainable findings, reproducible checks, and machine-readable evidence suitable for developer workflows and CI pipelines.

> **Project status:** Early development. The initial release is not a security certification tool and must not be treated as proof that an MCP deployment is secure.

## Current capabilities

### Static MCP configuration scanner

The scanner accepts JSON and JSONC configurations using either the portable `mcpServers` structure or the VS Code editor-managed `servers` structure. It reports evidence-backed indicators for:
- literal credential-like values in server environment settings (values are redacted and never emitted);
- literal credentials in sensitive HTTP headers such as `Authorization` and `X-API-Key` (values are redacted and never emitted);
- shell interpreters used with command-string switches;
- non-loopback remote HTTP endpoints;
- selected Docker host-privilege arguments;
- private or link-local IP literals used as MCP endpoints (without DNS resolution).

The scanner reads only the file explicitly supplied by the user. It does not execute configured commands, start MCP servers, resolve variables, read referenced environment files, or make network requests. Input files are limited to 1 MiB. JSONC comments and trailing commas are supported.

Export static scan results as SARIF 2.1.0 for code-scanning and security-reporting integrations:

```bash
uv run mcp-assurance scan path/to/mcp-config.json --format sarif --output report.sarif
```

JSON remains the default output format. SARIF output includes stable rule identifiers, severity, affected artifact, evidence, confidence, and remediation guidance. A self-contained HTML report is also available for sharing and review:

```bash
uv run mcp-assurance scan path/to/mcp-config.json --format html --output report.html
```

The HTML renderer escapes configuration-derived content and does not load external scripts, stylesheets, fonts, or images. A severity policy can fail CI while preserving the report:

```bash
uv run mcp-assurance scan path/to/mcp-config.json --format sarif --output report.sarif --fail-on-severity high
```

The threshold accepts `info`, `low`, `medium`, `high`, or `critical`; findings at or above the selected level return exit code **1**. Invalid thresholds return **2**. For repeatable team settings, use a versioned JSON policy with `--policy examples/policy.json`. Policies can combine a severity threshold with explicit blocking rule IDs. See [Scan Policy Files](docs/POLICY.md). Without either option, scanning remains report-only.

A reusable GitHub Actions workflow is available at `.github/workflows/security-scan.yml`. It runs the scan in a caller repository, preserves the SARIF artifact even when the policy gate fails, and can optionally upload the report to GitHub code scanning. See [GitHub Actions integration](docs/GITHUB_ACTIONS.md) for configuration and permission requirements.

See [Static Configuration Scanner](docs/CONFIG_SCANNER.md) for scope, rules, safety guarantees, and limitations.

### Offline MCP protocol transcript validation

Validate captured MCP JSON-RPC exchanges and the initialization lifecycle without starting a server or opening a network connection:

```bash
uv run mcp-assurance protocol-validate tests/fixtures/protocol-valid.json --output protocol-report.json

# Export protocol findings for GitHub Code Scanning / SARIF consumers
uv run mcp-assurance protocol-validate capture.json --format sarif --output protocol-report.sarif

# Print or save a concise human-readable validation summary
uv run mcp-assurance protocol-validate capture.json --format text --output protocol-summary.txt
```

The versioned transcript format checks JSON-RPC 2.0 message shapes, request/response ID pairing, both the legacy 2025-11-25 initialize/initialized lifecycle and the stateless 2026-07-28 request metadata/result conventions, plus selected tools/list result structures and stateless `subscriptions/listen` acknowledgement/notification correlation. Exit code **0** means the transcript passed these checks, **1** means protocol issues were found (the report is still written), and **2** means the transcript or report could not be processed. Use `--format sarif` to export protocol issues as SARIF 2.1.0 for code-scanning integrations, or `--format text` for a concise pass/fail summary with message counts and ordered issue details. This is offline evidence validation, not a live protocol compatibility certification.

See [Protocol Transcript Validation](docs/PROTOCOL_TESTING.md) for the transcript contract and scope.

An explicitly authorized, read-only HTTPS probe is also available for the legacy 2025-11-25 and stateless 2026-07-28 protocol flows. It requires both --allow-network and an exact --allow-host entry; it pins validated public DNS results, bounds timeouts and response sizes, and sends only initialize/initialized/tools/list for legacy or server/discover/tools/list for stateless. It never invokes a tool or loads configured credentials. Legacy session IDs are forwarded only when assigned by the server, with an explicit cleanup attempt after the probe. Optional bearer authentication requires explicitly naming an environment variable with `--bearer-token-env`; tokens are never printed or included in reports. See [Live Protocol Probe](docs/LIVE_PROTOCOL_TESTING.md) for the safety contract and limitations.

### Offline inventory and integrity snapshots

MCP Assurance can build a deterministic inventory snapshot from a user-supplied JSON manifest and compare two snapshots for additions, removals, and metadata changes.

Create a snapshot:

```bash
uv run mcp-assurance inventory tests/fixtures/inventory-minimal.json --output baseline.json
```

Compare it with a later snapshot:

```bash
uv run mcp-assurance diff baseline.json current.json --output drift.json
```

Use drift detection as a CI/CD security gate:

```bash
uv run mcp-assurance diff baseline.json current.json --output drift.json --fail-on-drift
```

With `--fail-on-drift`, the command exits with **1** when drift is detected and **0** when the snapshots match. Invalid input or operational errors exit with **2**. The diff report is still emitted or saved before the drift exit code is returned.

This capability is currently **offline and fixture-driven**. It does not connect to MCP servers, discover live tools, invoke tools, or verify remote runtime behavior. Tool input/output schemas are fingerprinted; raw schemas are not retained in snapshots. A detected difference indicates drift, not malicious activity. When drift is present, the CLI explicitly advises reviewing the changed assets and fields before treating the change as an incident.

See [Offline Inventory and Integrity Snapshots](docs/INVENTORY.md) for the manifest contract, determinism guarantees, and limitations.

### Desktop preview (early development)

A first local desktop interface is available on Windows through Python's built-in Tkinter UI:

```bash
uv run mcp-assurance-desktop
```

Open a JSON/JSONC configuration, run the static assessment, inspect evidence and remediation, and export JSON, SARIF, HTML, or spreadsheet-safe CSV. CSV exports quote fields and neutralize formula-leading values to reduce spreadsheet formula-injection risk. The desktop preview performs no network requests and does not launch configured MCP commands. A Windows one-file executable is built and smoke-tested by the [Windows desktop build workflow](.github/workflows/windows-desktop.yml). The workflow artifact is an unsigned development preview, not an installer or stable release; see [Installation and upgrade](docs/INSTALLATION.md).

## Project goals

- Assess MCP server configurations and deployment posture.
- Identify risky permissions, exposed secrets, unsafe transport settings, and integrity drift.
- Validate protocol behavior through explicit, controlled test scenarios.
- Produce evidence-backed findings in human-readable and machine-readable formats.
- Integrate security checks into local development and CI/CD.

## Security principles

1. **Safe by default:** static assessment first; no server execution or tool invocation unless a future test explicitly opts in.
2. **Evidence over labels:** every finding should include the observed evidence, affected asset, rationale, and remediation guidance.
3. **Least privilege:** checks should avoid requesting or exposing secrets and should recommend narrowly scoped access.
4. **No silent network activity:** assessment must clearly disclose when a check requires network access.
5. **Reproducibility:** stable rule identifiers, deterministic output, and documented test fixtures.

## Development

Requirements: Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --locked --all-groups
uv run mcp-assurance --help
uv run mcp-assurance scan tests/fixtures/claude-desktop-minimal.json
uv run mcp-assurance scan tests/fixtures/claude-desktop-minimal.json --format sarif --output report.sarif
uv run mcp-assurance scan tests/fixtures/claude-desktop-minimal.json --format html --output report.html
uv run mcp-assurance protocol-validate tests/fixtures/protocol-valid.json
uv run mcp-assurance inventory tests/fixtures/inventory-minimal.json --output baseline.json
uv run mcp-assurance diff baseline.json current.json --output drift.json
uv run pytest
uv run ruff check .
uv run ruff format --check .
```

## Documentation

- [Changelog](CHANGELOG.md)
- [Runtime and platform compatibility](docs/COMPATIBILITY.md)
- [Release readiness checklist](docs/RELEASE_CHECKLIST.md)
- [Release workflow](.github/workflows/release.yml) — tag-triggered quality gates, dependency audit, wheel/sdist builds, CycloneDX SBOM, SHA-256 checksums, build provenance attestation, and draft GitHub release.
- [Architecture](docs/ARCHITECTURE.md)
- [Installation and upgrade](docs/INSTALLATION.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Product specification](docs/SPECIFICATION.md)
- [Static configuration scanner](docs/CONFIG_SCANNER.md)
- [Offline inventory and integrity snapshots](docs/INVENTORY.md)
- [Scan policy files](docs/POLICY.md)
- [GitHub Actions integration](docs/GITHUB_ACTIONS.md)
- [Protocol compatibility matrix](docs/PROTOCOL_COMPATIBILITY.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## Protocol compatibility

The project tracks the official [Model Context Protocol specification](https://modelcontextprotocol.io/specification/2026-07-28). Protocol-specific checks will declare the specification revision they target. Compatibility claims will only be made after automated tests against pinned fixtures and supported SDK versions.

## Editions and license

The community edition in this repository is licensed under the Apache License 2.0. It is intended to remain a useful, independently usable security assessment toolkit, including its core scanning, protocol validation, inventory, reporting, and CI/CD capabilities.

MCP Assurance follows an **Open Core** product strategy. A separate Enterprise offering is planned for organization-wide capabilities such as centralized environment management, advanced policy administration, continuous monitoring and alerting, consolidated dashboards, role-based access control, and enterprise identity integration. These Enterprise capabilities are not implemented or included in this repository, and no Enterprise release or availability is being announced here.

The Apache-2.0 license applies to the material in this repository except where a file or third-party notice identifies separate licensing terms. Third-party attribution and license terms are recorded in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

See [LICENSE](LICENSE) for the full license text.
