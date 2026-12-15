# MCP Assurance

**Security assessment, protocol testing, and integrity monitoring for Model Context Protocol (MCP) environments.**

MCP Assurance is an open-source security engineering toolkit for assessing MCP deployments. It is designed to produce explainable findings, reproducible checks, and machine-readable evidence suitable for developer workflows and CI pipelines.

> **Project status:** Early development. The initial release is not a security certification tool and must not be treated as proof that an MCP deployment is secure.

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

## Planned capabilities

- MCP configuration discovery and static assessment.
- Risk rules with severity, confidence, evidence, and remediation.
- Tool and capability inventory with integrity snapshots.
- Controlled protocol conformance and negative testing.
- JSON, HTML, and SARIF reporting.
- CLI first, followed by a Windows desktop application.
- CI quality and security gates.

## Development

Requirements: Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --all-groups
uv run mcp-assurance --help
uv run pytest
uv run ruff check .
uv run ruff format --check .
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Product specification](docs/SPECIFICATION.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## Protocol compatibility

The project tracks the official [Model Context Protocol specification](https://modelcontextprotocol.io/specification/2026-07-28). Protocol-specific checks will declare the specification revision they target. Compatibility claims will only be made after automated tests against pinned fixtures and supported SDK versions.

## License

License selection is pending. Until a license is added, all rights are reserved by the copyright holder; do not assume the code is available for redistribution or commercial reuse.
