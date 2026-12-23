# Roadmap

This roadmap describes intended work, not completed capabilities. Items move to done only after implementation, tests, and documentation are merged.

## 0.1 — Foundation
- [x] Public repository and product boundary
- [x] Architecture, threat model, and product specification
- [x] Typed finding and scan-result contracts
- [x] Deterministic rule-engine interface
- [x] Cross-platform CI baseline
- [x] Verify first CI run and resolve all failures

## 0.2 — Static configuration assessment
- [x] Define initial supported JSON structures and versioned fixtures
- [x] Parse configuration without executing commands or resolving secrets
- [x] Normalize server entries and detect supported transport patterns
- [x] Add evidence-backed rules for credential literals, shell command strings, remote HTTP, and Docker privilege patterns
- [x] Redact credential values and emit JSON reports
- [x] Detect and redact literal credentials in sensitive HTTP headers
- [x] Add initial portable, VS Code, and Copilot CLI field-shape validation plus JSONC parsing
- [x] Add documented client-format validation profiles and regression fixtures
- [x] Add stable parser profile IDs, source revisions, and schema-status metadata
- [x] Validate VS Code editor-managed root inputs and sandbox rule scopes
- [x] Validate VS Code development-mode watch/debug options and stdio-only server sandbox scope
- [x] Pin a normalized, versioned snapshot of VS Code's runtime-defined \`vscode://schemas/mcp\` schema subset
- [ ] Import and pin other client-published JSON Schemas when vendors publish stable machine-readable schemas
- [x] Add safe automatic discovery with explicit opt-in and path boundaries
- [x] Track current Devin Local/Windsurf user and workspace configuration paths plus legacy path compatibility
- [x] Add reviewed false-positive fixtures for secret placeholders, local HTTP, shell invocation, and Docker mounts
- [x] Flag literal private/link-local MCP endpoints without DNS resolution

## 0.3 — Inventory and integrity
- [x] Define an offline manifest for tools, resources, prompts, and capabilities
- [x] Canonicalize inventories for stable snapshots
- [x] Detect additions, removals, and meaningful metadata changes
- [x] Document snapshot trust boundaries and offline-only limitations
- [x] Explain integrity drift without assuming every change is malicious

## 0.4 — Controlled protocol testing
- [x] Add offline MCP JSON-RPC transcript validation for legacy 2025-11-25 and stateless 2026-07-28 lifecycles
- [x] Pin transcript validation to MCP specification revisions 2025-11-25 and 2026-07-28
- [x] Add an initial Python SDK interoperability smoke test for both protocol eras
- [x] Add opt-in, non-destructive protocol checks for legacy 2025-11-25 and stateless 2026-07-28
- [x] Add bounded timeouts, exact target allowlists, and explicit network disclosure
- [x] Add live probe safety and protocol-flow tests
- [x] Add a TypeScript SDK 2026-07-28 stateless response smoke test
- [x] Add a Go SDK 2026-07-28 stateless Streamable HTTP smoke test
- [x] Add a C# SDK 2026-07-28 stateless ASP.NET Core HTTP smoke test
- [x] Run the Python read-only probe against official Go and C# stateless servers in CI
- [x] Run the Python read-only probe against the official TypeScript stateless server
- [x] Add a Java SDK 2.2.0 modern Servlet compatibility fixture and run the Python read-only probe against it in CI
- [x] Add bounded Streamable HTTP SSE response parsing
- [x] Support legacy HTTP session IDs and attempt explicit session cleanup
- [x] Add explicit environment-based bearer authentication with secret redaction
- [x] Add deterministic SARIF 2.1.0 reports for offline protocol validation
- [x] Add concise human-readable protocol validation summaries
- [x] Validate `tools/list`, `resources/list`, `resources/templates/list`, and `prompts/list` descriptors, optional metadata, and duplicate identifiers in offline transcripts
- [x] Validate `resources/read` resource content and `prompts/get` message structures in offline transcripts
- [x] Validate `tools/call` request parameters and result content structures in offline transcripts
- [x] Validate list cursor types and detect repeated pagination cursor cycles
- [x] Validate stateless resource/prompt list cache hints and non-negative TTL
- [x] Validate stateless Multi Round-Trip Requests for `tools/call`, `resources/read`, and `prompts/get` in offline transcripts
- [x] Validate stateless `subscriptions/listen` filters, acknowledgements, and notification correlation in offline transcripts
- [x] Add broader Streamable HTTP transport fixtures and deterministic protocol test report summaries

## 0.5 — CI policy and reporting
- [x] SARIF 2.1.0 output for static configuration findings
- [x] Configurable severity thresholds and CI exit codes
- [x] Versioned JSON policy files with rule-ID gates
- [x] HTML report with evidence and remediation
- [x] GitHub Actions example and reusable workflow

## 0.6 — Desktop and release
- [ ] Windows desktop application
  - [x] Build one-file executable and smoke-test bundled Python/Tcl runtime in CI
  - [x] Write exported reports atomically and show explicit failure feedback
  - [ ] Manual launch/close validation on a clean Windows machine (no config, MCP server, network, or secrets required)
  - [ ] Broader UX hardening and installer
- [x] Validate wheel and source distribution builds in CI and smoke-test wheel installation
- [x] Add automated dependency vulnerability auditing and CodeQL analysis
- [x] Configure Dependabot for Python dependencies and GitHub Actions
- [x] Add tag-triggered draft release workflow with quality gates, dependency audit, CycloneDX SBOM, SHA-256 checksums, and build provenance attestations
- [x] Document staged signed and reproducible packaging plan (implementation and verification remain pending)
- [x] Installation and upgrade documentation
- [x] Add release checklist, changelog, and runtime/platform compatibility statement

## Release quality gates

A milestone is not complete until its tests pass on supported operating systems, security-sensitive behavior is reviewed, documentation is updated, and known limitations are recorded.
