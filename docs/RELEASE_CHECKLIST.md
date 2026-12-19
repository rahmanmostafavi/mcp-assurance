# Release Readiness Checklist

This checklist is a release gate for MCP Assurance. It is intentionally conservative: the project is in early development, and a passing checklist is not a security certification.

## Scope and version

- [ ] Select the release version and confirm it matches `pyproject.toml`.
- [ ] Define the release scope; defer incomplete or undocumented features.
- [ ] Review release notes for accurate capability and limitation statements.
- [ ] Confirm supported Python versions and operating systems in the compatibility statement.
- [ ] Verify the Apache License 2.0 text is present and matches the intended release.
- [ ] Verify `THIRD_PARTY_NOTICES.md` retains required attributions, including the MIT notice for the adapted VS Code MCP schema subset.
- [ ] Confirm the README and release metadata describe the Open Core model accurately; do not present planned Enterprise capabilities as implemented.

## Code and quality

- [ ] Review all changes since the previous release, including security-sensitive code.
- [ ] Run the full test suite on each supported Python/OS combination.
- [ ] Run `uv run ruff check .` and `uv run ruff format --check .`.
- [ ] Run `uv run mypy src` and resolve or explicitly document exceptions.
- [ ] Build source and wheel distributions; install the wheel in a clean environment and smoke-test the CLI.
- [ ] Verify CLI help, representative scanner/protocol/inventory commands, exit codes, and report outputs.
- [ ] Confirm no secrets, local paths, test-only artifacts, or unintended files are included in distributions.

## Security and protocol assurance

- [ ] Review the threat model and security policy for release-relevant changes.
- [ ] Confirm third-party schema snapshots and copied/adapted materials retain their required provenance and license notices.
- [ ] Verify dependency vulnerability audit and CodeQL workflows pass.
- [ ] Review findings and exceptions; automated scans are not proof of security.
- [ ] Verify network-capable probes remain opt-in, allowlist-bound, read-only, and documented.
- [ ] Confirm reports redact secrets and escape configuration-derived content.
- [ ] Validate protocol compatibility claims against pinned fixtures and SDK jobs; avoid claiming certification.

## Documentation and packaging

- [ ] Update `CHANGELOG.md` with user-visible changes, fixes, known limitations, and migration notes.
- [ ] Update README, installation instructions, roadmap, and compatibility statement as needed.
- [ ] Ensure installation and upgrade instructions match the actual artifact and release process.
- [ ] Confirm artifact names, version metadata, and checksums are accurate.
- [ ] Do not claim signed or reproducible packaging unless implemented and verified.

## GitHub release procedure

- [ ] Merge only after required PR checks pass and review is complete.
- [ ] Confirm main-branch CI and security workflows pass after merge.
- [ ] Create a version tag from the verified main commit.
- [ ] Publish release notes and artifacts with checksums and installation instructions.
- [ ] Verify the release page and download artifacts.
- [ ] Record the release commit, tag, artifact hashes, and known issues.

## Post-release

- [ ] Perform a clean-install smoke test using published instructions.
- [ ] Check that release assets are accessible and correctly versioned.
- [ ] Monitor issue reports and security disclosures.
- [ ] Prepare corrective release notes and a patch release if needed.

## Release limitations

MCP Assurance is an assessment toolkit, not a security certification product. Static findings, offline transcript checks, inventory drift detection, and controlled probes cover only their documented scope. Passing tests or automated security workflows does not establish that an MCP deployment is secure.
