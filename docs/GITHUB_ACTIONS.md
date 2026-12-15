# GitHub Actions Integration

MCP Assurance provides a reusable workflow at `.github/workflows/security-scan.yml`.

## Caller workflow

Copy the following pattern into a workflow in the repository containing the MCP configuration:

```yaml
name: MCP Security Assessment

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  mcp-assurance:
    uses: rahmanmostafavi/mcp-assurance/.github/workflows/security-scan.yml@main
    with:
      config-path: .vscode/mcp.json
      policy-path: examples/policy.json
      python-version: "3.12"
      mcp-assurance-ref: main
      upload-sarif: true
```

For production use, replace `@main` with a reviewed release tag or immutable commit SHA after releases are published. The reusable workflow's `mcp-assurance-ref` input controls which revision is installed.

## Inputs

| Input | Required | Default | Description |
|---|---:|---|---|
| `config-path` | Yes | — | MCP JSON/JSONC configuration path in the caller repository. |
| `policy-path` | No | Empty | Optional version 1 JSON policy path. |
| `python-version` | No | `3.12` | Python runtime. |
| `mcp-assurance-ref` | No | `main` | Git tag, branch, or commit used to install the scanner. |
| `upload-sarif` | No | `false` | Upload SARIF to GitHub code scanning. |

## Permissions and outputs

The caller must grant `contents: read`. To upload SARIF to GitHub code scanning, grant `security-events: write` and set `upload-sarif: true`.

The workflow:
1. Checks out the caller repository.
2. Installs the selected Python runtime and MCP Assurance revision.
3. Runs the static scan and writes `mcp-assurance.sarif`.
4. Uploads the SARIF file as a workflow artifact.
5. Optionally submits the SARIF report to GitHub code scanning.
6. Returns a failing workflow result if scanning, policy evaluation, or report generation failed.

The report upload happens before the final policy gate so that findings remain available for review when the scan intentionally fails CI.

## Security and scope

- The scanner reads only the explicitly supplied configuration file.
- It does not execute configured commands, start MCP servers, invoke tools, or make network requests during scanning.
- The reusable workflow downloads the selected MCP Assurance source revision from GitHub during installation.
- Pin `mcp-assurance-ref` to a reviewed tag or commit for reproducible and supply-chain-conscious CI usage.
- The current scanner is static configuration analysis, not a live MCP protocol test or security certification.
