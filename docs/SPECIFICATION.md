# Product Specification

## Product objective

Provide developers and security teams with a reproducible way to inspect MCP deployments, understand concrete security risks, validate protocol behavior, and enforce selected policies in CI.

## Primary users

- MCP server developers.
- AI platform and infrastructure engineers.
- Application security engineers.
- Teams operating internal MCP integrations.

## Initial milestone (0.1)

1. Installable Python package and CLI.
2. Typed finding and scan-result contracts.
3. Deterministic rule engine.
4. Unit-test and lint baseline.
5. Documented safe-execution model.
6. Initial static configuration assessment in the next implementation milestone.

## Functional requirements

- FR-01: Every check has a stable rule identifier.
- FR-02: Every finding includes severity, confidence, affected asset, description, evidence, and remediation.
- FR-03: Findings are emitted in deterministic order.
- FR-04: Static mode must not execute configured server commands or invoke tools.
- FR-05: Reports must support a versioned machine-readable schema.
- FR-06: Redaction must occur before sensitive values are persisted or displayed.
- FR-07: Active protocol checks must be opt-in and bounded.
- FR-08: CI mode must support policy thresholds and non-zero exit codes when configured thresholds are exceeded.

## Non-functional requirements

- Python 3.12 or newer.
- Windows support is a first-class release target.
- Offline static assessment wherever possible.
- Clear error messages and structured logs.
- Test coverage for domain logic and security-sensitive parsing.
- No telemetry by default.

## Non-goals

- Replacing MCP Inspector.
- Replacing endpoint detection or network firewalls.
- Guaranteeing that an MCP server is safe.
- Automatically approving or executing tools.
- Performing destructive penetration tests.

## Acceptance criteria for 0.1 foundation

- Package metadata is valid.
- CLI starts and reports its version.
- Domain models validate invalid inputs.
- Rule engine rejects duplicate identifiers.
- Unit tests, Ruff lint, and Ruff formatting pass in CI.
