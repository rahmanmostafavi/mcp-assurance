# Architecture

## Product boundary

MCP Assurance is an assessment and testing toolkit. It is not an MCP host, reverse proxy, endpoint protection product, or security certification authority.

The initial architecture is local-first and CLI-first. Static inspection is the default execution mode. Network probes, process launch, and tool invocation must be explicit opt-ins with documented scope and safety limits.

## Architectural layers

- CLI and presentation: command parsing, progress, and human-readable summaries.
- Application services: orchestration of discovery, assessment, protocol tests, snapshots, and reporting.
- Domain: findings, assets, rule metadata, severity, confidence, evidence, and remediation.
- Adapters: filesystem, MCP transport clients, configuration readers, and report writers.
- Policy engine: deterministic evaluation of registered checks against normalized evidence.

Dependencies point inward. Domain models must not depend on CLI, filesystem, or transport implementations.

## Core contracts

Every rule has a stable identifier and returns zero or more findings. Findings include severity, confidence, affected asset, evidence, remediation, and optional references. A rule must not claim that a vulnerability exists solely because a configuration pattern is unfamiliar.

Rules must be deterministic for the same normalized input. Ordering of rules and findings is stable.

## Execution safety

- Static assessment must never launch configured commands.
- Static assessment must never invoke MCP tools.
- Secrets must be redacted before persistence or display.
- Network access is disabled unless a command explicitly requests it.
- Active tests must use an allowlisted target and bounded timeouts.
- Destructive or state-changing tests are excluded from the initial release.

## Protocol compatibility

The compatibility layer tracks a declared MCP specification revision. The initial supported revisions are the legacy 2025-11-25 lifecycle and the stateless 2026-07-28 request-metadata lifecycle. Protocol message schemas and transport behavior must be tested against pinned fixtures and versioned test cases.

The protocol adapter is isolated from rule logic so future specification revisions do not require rewriting the domain model. Offline transcript validation and opt-in live Streamable HTTP probing are separate paths with distinct trust boundaries.

## Planned components

- discovery: locate supported MCP configuration sources.
- inventory: normalize servers, transports, capabilities, tools, resources, and prompts.
- assessment: execute static rules and policy checks.
- integrity: create and compare canonical inventory snapshots.
- protocol: perform opt-in, non-destructive protocol tests.
- reporting: JSON, HTML, and SARIF output for static findings; JSON and SARIF output for offline protocol validation.
- cli: user-facing commands.

## Quality attributes

Security, explainability, deterministic output, backward-compatible report schemas, testability, and clear failure modes take priority over feature count.
