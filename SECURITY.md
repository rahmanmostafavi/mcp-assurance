# Security policy

## Reporting a vulnerability

Please do not report suspected vulnerabilities in public issues or discussions.

Use GitHub's **Report a vulnerability** workflow in the repository's Security tab to submit a private report with:
- affected version or commit;
- a concise impact description;
- reproducible steps or a minimal proof of concept;
- any suggested mitigation.

Do not include real credentials, production MCP endpoints, or private configuration files in a report unless they are essential and have been safely redacted.

## Scope

Security reports are in scope for the MCP Assurance application, its CLI, configuration parsers, protocol validators, live probe, reusable GitHub Actions workflow, and release artifacts.

The live probe is opt-in and must remain constrained by exact target allowlists, bounded requests and responses, explicit network disclosure, and read-only protocol methods. Reports should not expose bearer tokens, session identifiers, or literal credential values.
