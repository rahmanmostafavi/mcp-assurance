# Roadmap

This roadmap describes intended work, not completed capabilities. Items move to done only after implementation, tests, and documentation are merged.

## 0.1 — Foundation
- [x] Public repository and product boundary
- [x] Architecture, threat model, and product specification
- [x] Typed finding and scan-result contracts
- [x] Deterministic rule-engine interface
- [x] Cross-platform CI baseline
- [ ] Verify first CI run and resolve all failures

## 0.2 — Static configuration assessment
- [ ] Define supported MCP client configuration formats and versioned fixtures
- [ ] Parse configuration without executing commands or resolving secrets
- [ ] Normalize server entries and transport settings
- [ ] Add evidence-backed rules for risky command, argument, environment, and transport patterns
- [ ] Add safe redaction and JSON report schema

## 0.3 — Inventory and integrity
- [ ] Normalize tools, resources, prompts, and capability metadata
- [ ] Canonicalize inventories for stable snapshots
- [ ] Detect additions, removals, and meaningful metadata changes
- [ ] Explain integrity drift without assuming every change is malicious

## 0.4 — Controlled protocol testing
- [ ] Pin supported MCP specification revisions and SDK compatibility matrix
- [ ] Add opt-in, non-destructive protocol checks
- [ ] Add bounded timeouts, target allowlists, and explicit network disclosure
- [ ] Add protocol test reports and reproducible fixtures

## 0.5 — CI policy and reporting
- [ ] SARIF output
- [ ] Configurable severity thresholds and CI exit codes
- [ ] HTML report with evidence and remediation
- [ ] GitHub Actions example and reusable workflow

## 0.6 — Desktop and release
- [ ] Windows desktop application
- [ ] Signed and reproducible packaging plan
- [ ] Installation and upgrade documentation
- [ ] Release checklist, changelog, and compatibility statement

## Release quality gates

A milestone is not complete until its tests pass on supported operating systems, security-sensitive behavior is reviewed, documentation is updated, and known limitations are recorded.
