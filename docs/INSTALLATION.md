# Installation and upgrade

## Current distribution status

MCP Assurance is in early development. No official PyPI release or signed installer is currently published. The supported installation path today is from a source checkout or from a locally built wheel. The project metadata still has a pending license decision; do not assume that the repository may be redistributed or used commercially.

Requirements:

- Python 3.12 or newer.
- uv installed and available on PATH.
- Git, if installing from the source repository.

## Install from source

Clone the repository and enter its directory:

    git clone https://github.com/rahmanmostafavi/mcp-assurance.git
    cd mcp-assurance

Create or synchronize the project environment, including development tools:

    uv sync --all-groups

Run the CLI from the checkout:

    uv run mcp-assurance --help
    uv run mcp-assurance scan tests/fixtures/claude-desktop-minimal.json

Run the automated checks before making changes:

    uv run pytest
    uv run ruff check .
    uv run ruff format --check .

These commands work in Windows PowerShell, Command Prompt, and common Unix shells.

## Build distributable packages

From the repository root:

    uv build

The wheel and source distribution are written to dist/. The current package version is defined in pyproject.toml; do not assume the example wheel filename remains unchanged after a version update.

## Install a locally built wheel

Create an isolated environment:

    uv venv .venv-install

On Windows PowerShell:

    uv pip install --python .venv-install\Scripts\python.exe --upgrade dist\mcp_assurance-0.1.0-py3-none-any.whl
    .venv-install\Scripts\mcp-assurance.exe --help

On Linux or macOS:

    uv pip install --python .venv-install/bin/python --upgrade dist/mcp_assurance-0.1.0-py3-none-any.whl
    .venv-install/bin/mcp-assurance --help

Use the actual wheel filename generated in your dist/ directory.

## Upgrade a source checkout

Fetch the latest repository changes and synchronize the environment:

    git pull --ff-only
    uv sync --all-groups

If you have local uncommitted changes, commit or safely stash them before pulling. Review the changelog and compatibility notes when they are published.

## Upgrade a locally installed wheel

Build the newer wheel, then run the same uv pip install --upgrade command shown above with the new wheel path. This replaces the installed package in that environment. Keep the environment isolated from the source checkout to avoid mixing development and installed-package dependencies.

## Uninstall

Remove the isolated environment directory created for the wheel installation:

- Windows: delete .venv-install/.
- Linux or macOS: delete .venv-install/.

For a source checkout, remove the repository directory after preserving any files you need. No system-wide services or background processes are installed.

## Release and security notes

Until an official release is published:

- Install only from a repository revision or wheel whose origin you trust.
- Verify CI status for the exact commit before building.
- Do not provide production security certification based solely on MCP Assurance output.
- Do not treat a successful scan or protocol probe as proof that an MCP deployment is secure.

Official package publishing, signed artifacts, checksums, and a formal upgrade channel remain release tasks.
