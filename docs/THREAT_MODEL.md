# Threat Model

## Status and scope

This is the implementation-oriented threat model for the current CLI release candidate. It describes controls that exist today and residual risks that remain. It is not a security certification or a claim that every threat is detected.

MCP Assurance is an assessment and testing toolkit. It is not an MCP host, reverse proxy, runtime enforcement gateway, vulnerability scanner for arbitrary code, or server certification authority.

## Security objectives

1. Never execute commands or invoke MCP tools during static assessment.
2. Make network activity explicit, target-scoped, bounded, and read-only.
3. Treat configuration files, server metadata, tool descriptors, protocol responses, and report inputs as untrusted data.
4. Prevent credential values from entering findings or ordinary reports.
5. Produce deterministic, explainable evidence and distinguish observed facts from inferred risk.
6. Keep unsupported protocol behavior and coverage gaps visible.

## Assets and sensitive data

- Local MCP configuration files and their filesystem paths.
- Server names, endpoints, transport settings, tool names, descriptions, annotations, and input schemas.
- Environment variable names and references; literal secret values in configuration.
- Explicit bearer credentials supplied for an active probe.
- Legacy MCP session identifiers assigned during an active probe.
- Inventory snapshots, drift reports, transcript captures, JSON/SARIF/HTML reports.
- CI credentials, repository permissions, release artifacts, and dependency metadata.

Configuration paths, server metadata, tool names, and report contents may be sensitive even when credential values are redacted. Users should protect generated artifacts accordingly.

## Trust boundaries

1. **User files → parsers:** JSON/JSONC files and captured transcripts are untrusted input.
2. **Local configuration → third-party commands:** configured commands are data only; the scanner does not launch them.
3. **MCP client → remote server:** a live probe sends a narrow set of protocol requests to an explicitly authorized endpoint.
4. **Remote server → validator:** every response and descriptor is untrusted and must pass bounded parsing and structural checks.
5. **Assessment engine → report destination:** report content is derived from untrusted input and must be escaped or serialized safely.
6. **CI runner → external dependencies:** SDK fixtures and Python dependencies are resolved from package registries and pinned direct versions where supported.

## Threat scenarios and current controls

| ID | Threat | Current controls | Residual risk |
|---|---|---|---|
| TA-01 | Literal credentials in configuration | Detects selected secret-like environment keys and sensitive HTTP headers; values are redacted from findings. Recognized environment/input placeholders are not treated as literal secrets. | Pattern-based coverage is incomplete. Secrets embedded in arbitrary descriptions, scripts, or unsupported fields may not be detected. |
| TA-02 | Excessive command, filesystem, or container access | Static rules flag selected shell command-string patterns and high-risk Docker privileges/mounts. No configured command is executed. | Rules are indicators, not a full semantic analysis of command behavior or operating-system permissions. |
| TA-03 | Unexpected tool or capability changes | Offline canonical inventory snapshots and deterministic drift reports identify additions, removals, and metadata changes. | Drift is not proof of malicious activity. The initial inventory is manifest-driven and does not discover live remote inventories automatically. |
| TA-04 | Malicious or malformed configuration/transcript input | Bounded file sizes, strict Pydantic models, duplicate JSON-key rejection, non-standard numeric rejection, and message-count limits. | Parser defects and unsupported vendor-specific formats remain possible. |
| TA-05 | SSRF or DNS rebinding through an active probe | Network is opt-in; HTTPS only; port 443 only; exact hostname allowlist; every resolved address must be globally routable; one validated IP is pinned for the socket; TLS hostname verification remains enabled; redirects are not followed. | The user must still authorize the intended public host. Public endpoints can be malicious or compromised. DNS and network infrastructure remain external dependencies. |
| TA-06 | Active probe causes side effects | Probe sends only legacy initialize/initialized/tools/list or stateless server/discover/tools/list. It never sends tools/call. Timeouts and response sizes are bounded. Legacy session cleanup is attempted. | Remote servers may have implementation bugs or side effects in nominally read-only methods. Cleanup can be unsupported or fail. |
| TA-07 | Credential disclosure during active testing | No configured credentials are loaded. Bearer authentication requires an explicit environment-variable option; token syntax and length are validated; token values are not printed or placed in reports. | The authorized server receives the bearer token. Users must ensure the environment variable contains the intended credential and protect process/runner access. |
| TA-08 | HTML/report injection | HTML report fields are escaped; generated HTML uses inline CSS and no external scripts, fonts, or resources. JSON and SARIF are serialized by standard encoders. | Reports can still disclose file paths, server metadata, endpoint names, and tool descriptors. Treat them as potentially sensitive artifacts. |
| TA-09 | Oversized or hostile server responses | Live probe enforces a maximum response size, bounded timeout, strict JSON object parsing, duplicate-key rejection, and constrained SSE event handling. | Resource limits reduce but do not eliminate implementation-level parser or runtime risks. |
| TA-10 | Misleading security conclusions | Findings carry stable rule IDs and evidence; drift is explicitly described as a change indicator; protocol checks disclose their supported revisions and limitations. | False positives and false negatives remain. Passing checks do not prove a deployment is secure or fully MCP-conformant. |
| TA-11 | Dependency or CI supply-chain compromise | CI tests pinned SDK releases, audits installed Python dependencies, runs CodeQL, and uses Dependabot. Cross-SDK fixtures do not contact public MCP services. | GitHub Actions and transitive dependencies are not all pinned by immutable digest. SBOM review, signed reproducible releases, and broader supply-chain controls remain release work. |

## Implemented resource limits and execution rules

- Static configuration input: maximum 1 MiB.
- Scan policy input: maximum 64 KiB.
- Offline inventory manifest and snapshot input: maximum 2 MiB.
- Offline transcript input: maximum 2 MiB and 10,000 messages.
- Live probe timeout: greater than zero and at most 30 seconds.
- Live probe response body: at most 1 MiB.
- Bearer token: explicit opt-in, maximum 8 KiB, restricted character set.
- Live probe target: exact allowlisted hostname, HTTPS, TCP port 443, globally routable DNS answers.
- Static scan and offline transcript validation do not make network requests.
- Static scan does not resolve environment variables or execute configured commands.
- No current active probe starts stdio processes or invokes MCP tools.

## Protocol and SDK compatibility evidence

The project validates the legacy 2025-11-25 lifecycle and stateless 2026-07-28 request metadata/result conventions. Python SDK interoperability is exercised through public client/server APIs and ASGI transport tests. The Python read-only probe runs end-to-end in CI against local fixtures built with the official TypeScript, Go, C#, and Java SDKs.

These are targeted interoperability tests, not complete specification conformance. SDK fixtures use isolated loopback HTTP adapters that replace the production DNS/HTTPS connection layer; they validate request construction and protocol response handling, not production TLS. Production live-probe TLS hostname verification and pinned-IP connection behavior are tested separately.

## Data handling

- Static assessment reads only explicitly supplied files, except when the user explicitly invokes documented configuration discovery.
- No configuration content is uploaded to an MCP Assurance service; the tool has no telemetry service.
- Secret-like values are not copied into findings. Reports may still contain paths, hostnames, server/tool metadata, issue messages, and evidence strings.
- SARIF protocol reports include the transcript artifact path and zero-based message indexes.
- Active probe bearer tokens are sent only to the explicitly allowlisted HTTPS endpoint and are not included in its JSON report.
- Users should store reports and transcript captures with access controls appropriate to their contents.

## Assumptions

- The local operating system, Python runtime, and CI runner are not already compromised.
- The user has authority to inspect local configuration and to probe each explicitly allowlisted remote endpoint.
- Package registries, GitHub Actions, GitHub, and DNS are trusted infrastructure dependencies but remain outside the application's control.
- Server-provided metadata and protocol responses are untrusted even when the endpoint is allowlisted.

## Explicit non-goals

- Blocking or mediating live MCP tool calls.
- Runtime enforcement, network proxying, or endpoint protection.
- Arbitrary stdio process execution as part of a live test.
- Destructive penetration testing or exploitation.
- Proving that an MCP server, SDK, tool, or deployment is safe.
- Certifying full conformance from a narrow smoke test.

## Rule quality requirements

Every security rule must document its rationale, expected evidence, limitations, false-positive considerations, and remediation. A finding must distinguish observed facts from inferred risk. New protocol coverage must be tied to a named specification revision and reproducible fixtures.
