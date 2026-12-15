# Threat Model

## Status

Initial working threat model. This document will evolve alongside implemented checks. It is not a claim that all listed threats are currently detected.

## Assets

- Local MCP client/server configuration.
- Environment variables and credential references.
- Tool names, descriptions, input schemas, and annotations.
- Resource and prompt metadata.
- Transport endpoints and authorization metadata.
- Integrity snapshots and assessment reports.

## Trust boundaries

1. Local user configuration versus third-party server packages.
2. MCP client versus MCP server.
3. Static input files versus active network targets.
4. Assessment process versus report/output destinations.
5. Trusted policy definitions versus untrusted server-provided metadata.

## Threat scenarios

| ID | Threat | Potential impact | Planned control |
|---|---|---|---|
| TA-01 | Secret embedded in configuration | Credential disclosure | Secret-pattern detection and redaction |
| TA-02 | Overly broad filesystem or command access | Unauthorized local access | Permission and command-scope assessment |
| TA-03 | Tool description or schema changes unexpectedly | Tool poisoning or changed behavior | Canonical inventory and integrity diff |
| TA-04 | Untrusted server metadata influences assessment | False negatives or misleading output | Treat remote metadata as untrusted data |
| TA-05 | Unsafe transport exposure | Unauthorized remote access | Transport and endpoint posture checks |
| TA-06 | Malicious or malformed protocol payload | Parser failure or unsafe behavior | Strict schema validation and bounded parsing |
| TA-07 | Active test causes side effects | Data loss or service disruption | Static-by-default; explicit opt-in; non-destructive scope |
| TA-08 | Sensitive evidence leaks into reports | Secondary disclosure | Redaction, output review, and data minimization |

## Security assumptions

- The local operating system and Python runtime are not already compromised.
- Users control the files and targets they ask the tool to assess.
- Configuration files, server metadata, tool descriptions, and protocol responses are untrusted input.
- A clean assessment means only that implemented checks did not identify a known issue; it does not prove security.

## Out of scope for the initial milestone

- Blocking malicious tool calls at runtime.
- Acting as a network security gateway or MCP proxy.
- Executing arbitrary server tools to infer their intent.
- Certifying third-party MCP servers as safe.
- Exploitation, persistence, or destructive penetration testing.

## Required rule quality

Every security rule must document its rationale, expected evidence, limitations, false-positive considerations, and remediation. Findings must distinguish observed facts from inferred risk.
