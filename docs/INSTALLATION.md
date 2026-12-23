# Installation and upgrade

## Current distribution status

MCP Assurance is in early development. The community edition is licensed under Apache License 2.0; see [LICENSE](../LICENSE) and [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md). No official PyPI package or signed installer is currently published.

The repository includes a tag-triggered GitHub Actions release pipeline. For a version tag matching the version in `pyproject.toml`, it runs quality and dependency-audit checks, builds wheel and source distributions, generates a CycloneDX SBOM and SHA-256 checksums, and creates or updates a **draft** GitHub release. GitHub build-provenance attestations are generated for the distributions. A draft release must be reviewed and manually published; a successful workflow does not itself constitute approval to publish.

Requirements:

- Python 3.12 or newer.
- [uv](https://docs.astral.sh/uv/) installed and available on PATH.
- Git, if installing from the source repository.

## Install from source

Clone the repository and enter its directory:

    git clone https://github.com/rahmanmostafavi/mcp-assurance.git
    cd mcp-assurance

Synchronize the project environment, including development tools:

    uv sync --locked --all-groups

Run the CLI:

    uv run mcp-assurance --help
    uv run mcp-assurance scan tests/fixtures/claude-desktop-minimal.json

## Launch the desktop preview

The repository includes an initial desktop interface using Python's built-in Tkinter module. After synchronizing the environment, run:

    uv run mcp-assurance-desktop

Select a JSON/JSONC MCP configuration, run a local static assessment, inspect finding evidence and remediation, and export JSON, SARIF, or HTML reports. This preview does not execute configured commands or make network requests. The [Windows desktop build workflow](../.github/workflows/windows-desktop.yml) creates a standalone one-file executable and runs a bundled Python/Tcl runtime smoke test. To obtain it, open a successful workflow run and download the `mcp-assurance-windows-desktop` artifact. The artifact is an unsigned development build, retained for 14 days; it is not an installer, does not have Authenticode signing, and has not yet completed manual end-user validation on a clean Windows machine. The minimal clean-machine check is to launch `MCP-Assurance.exe`, confirm the desktop window opens, and close it; no MCP server, internet connection, configuration file, or secret is required for this check.

## Build distributable packages

From the repository root:

    uv build

The wheel and source distribution are written to `dist/`. The package version is defined in `pyproject.toml`; use the actual filenames generated in that directory.

## Install a locally built wheel

Create an isolated environment:

    uv venv .venv-install

On Windows PowerShell:

    uv pip install --python .venv-install\Scripts\python.exe --upgrade dist\mcp_assurance-<version>-py3-none-any.whl
    .venv-install\Scripts\mcp-assurance.exe --help

On Linux or macOS:

    uv pip install --python .venv-install/bin/python --upgrade dist/mcp_assurance-<version>-py3-none-any.whl
    .venv-install/bin/mcp-assurance --help

Replace `<version>` with the version in the generated wheel filename.

## Verify a draft or published GitHub release

Before installing a release:

1. Open the release page and confirm the tag and source commit.
2. Download the wheel, source distribution, `SHA256SUMS.txt`, and CycloneDX SBOM.
3. Verify the downloaded package hashes against `SHA256SUMS.txt` (for example, with `sha256sum -c SHA256SUMS.txt` on Linux).
4. Verify the GitHub build-provenance attestation for the distribution using GitHub's attestation verification guidance.
5. Review the release notes, known limitations, and dependency audit outcome.

The checksum file detects accidental corruption; it does not independently prove publisher identity. Provenance attestations provide build-origin evidence and should be verified before trusting an artifact.

## Upgrade and uninstall

For a source checkout, fetch the desired reviewed revision and synchronize dependencies:

    git pull --ff-only
    uv sync --locked --all-groups

For a locally installed wheel, install the newer wheel with `uv pip install --upgrade` in the same isolated environment. To uninstall, remove the isolated environment directory created for the wheel.

## Security and release limitations

- MCP Assurance is an assessment toolkit, not a security certification product.
- A successful scan, protocol validation, CI run, or dependency audit does not prove that an MCP deployment is secure.
- Release artifacts are not yet a signed installer or a reproducibly built package. Build provenance attestations are not the same as a cryptographic signature on the wheel.
- `uv.lock` pins the resolved runtime and development dependency graph, including package artifact hashes. Build-system dependency isolation and byte-for-byte reproducible build outputs are not separately established, so reproducible builds are not claimed.
- Official PyPI publishing and a stable package installation channel remain future release tasks.


## Packaging roadmap

The staged proposal for package-level signing and reproducible builds is documented in [Signed and Reproducible Packaging Plan](SIGNED_REPRODUCIBLE_PACKAGING.md). It is a plan only; signing and byte-for-byte reproducibility are not yet implemented or claimed.
