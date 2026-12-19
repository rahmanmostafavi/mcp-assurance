# Release Readiness Checklist

This checklist is a release gate for MCP Assurance. A passing checklist is not a security certification.

## Scope and version

- [ ] Select the release version and confirm it matches `pyproject.toml` and the `vX.Y.Z` tag.
- [ ] Define the release scope; defer incomplete or undocumented features.
- [ ] Review release notes for accurate capabilities, limitations, and migration notes.
- [ ] Confirm supported Python versions and operating systems in the compatibility statement.
- [ ] Verify the Apache License 2.0 text and all third-party notices, including the MIT notice for the adapted VS Code MCP schema subset.
- [ ] Confirm README and release metadata describe Open Core accurately; planned Enterprise capabilities must not be presented as implemented.

## Code and quality

- [ ] Review all changes since the previous release, including security-sensitive code.
- [ ] Run the full test suite on each supported Python/OS combination.
- [ ] Run `uv run ruff check .`, `uv run ruff format --check .`, and `uv run mypy src`.
- [ ] Verify `uv lock --check` passes and install dependencies with `uv sync --locked --all-groups`.
- [ ] Build source and wheel distributions; install the wheel in a clean environment and smoke-test the CLI.
- [ ] Verify CLI help, representative scanner/protocol/inventory commands, exit codes, and report outputs.
- [ ] Confirm no secrets, local paths, test-only artifacts, or unintended files are included in distributions.

## Security and supply-chain evidence

- [ ] Verify dependency vulnerability audit and CodeQL workflows pass.
- [ ] Review security findings and exceptions; automated scans are not proof of security.
- [ ] Verify network-capable probes remain opt-in, allowlist-bound, read-only, and documented.
- [ ] Confirm reports redact secrets and escape configuration-derived content.
- [ ] Validate protocol compatibility claims against pinned fixtures and SDK jobs; avoid claiming certification.
- [ ] Review the generated CycloneDX SBOM and confirm it corresponds to the tagged source.
- [ ] Verify SHA-256 checksums for every distribution asset.
- [ ] Verify GitHub build-provenance attestations for the distribution artifacts.
- [ ] Verify all GitHub Actions references are pinned to reviewed full commit SHAs, with version comments kept current.
- [ ] Do not claim signed installers or reproducible builds unless those properties are separately implemented and verified.
- [ ] Follow the [Signed and Reproducible Packaging Plan](SIGNED_REPRODUCIBLE_PACKAGING.md); confirm each acceptance gate with evidence before updating product claims.

## Documentation and packaging

- [ ] Update `CHANGELOG.md` with user-visible changes, fixes, known limitations, and migration notes.
- [ ] Update README, installation instructions, roadmap, and compatibility statement as needed.
- [ ] Ensure installation and upgrade instructions match the actual artifact and release process.
- [ ] Confirm artifact names, version metadata, SBOM, checksums, and attestations are accurate.

## GitHub release procedure

- [ ] Merge only after required PR checks pass and review is complete.
- [ ] Confirm main-branch CI and security workflows pass after merge.
- [ ] Create a version tag from the verified main commit.
- [ ] Confirm the release workflow completes and creates a draft release; verify it refuses to modify an already published release.
- [ ] Review the draft, artifacts, SBOM, checksums, and provenance before manually publishing.
- [ ] Verify the published release page and perform a clean-install smoke test.
- [ ] Record the release commit, tag, artifact hashes, and known issues.

## Verifying artifact provenance

After downloading a distribution artifact (for example, the wheel) and authenticating with GitHub CLI, verify its provenance against this repository and the release workflow. Replace the filename and tag with the actual values:

```sh
gh attestation verify dist/mcp_assurance-<version>-py3-none-any.whl \
  --repo rahmanmostafavi/mcp-assurance \
  --signer-workflow rahmanmostafavi/mcp-assurance/.github/workflows/release.yml \
  --source-ref refs/tags/v<version>
```

The command checks the artifact's associated attestation, signer identity, and source reference. Treat successful verification as build-origin evidence—not as a guarantee that the software is secure. See the [GitHub CLI attestation verification manual](https://cli.github.com/manual/gh_attestation_verify) for flags and details.

## Post-release

- [ ] Check that release assets are accessible and correctly versioned.
- [ ] Monitor issue reports and security disclosures.
- [ ] Prepare corrective release notes and a patch release if needed.

## Release limitations

MCP Assurance is an assessment toolkit, not a security certification product. Static findings, offline transcript checks, inventory drift detection, and controlled probes cover only their documented scope. Passing tests or automated security workflows does not establish that an MCP deployment is secure.
