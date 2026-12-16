# Release checklist

This checklist is a gate, not a promise that a release is ready. Do not publish a release while any required item is unresolved.

## Current release blockers

- [ ] Choose and approve an open-source license.
- [ ] Replace the temporary `License pending` project metadata with the approved SPDX license identifier and add the matching LICENSE file.
- [ ] Confirm the chosen license is compatible with every bundled dependency and the intended commercial strategy.

## Before each release

- [ ] Review and update the version in `pyproject.toml`.
- [ ] Update `CHANGELOG.md` with user-visible changes, compatibility changes, and known limitations.
- [ ] Verify the protocol compatibility matrix and supported Python versions.
- [ ] Run the full CI matrix on Ubuntu and Windows with Python 3.12 and 3.13.
- [ ] Build both wheel and source distribution with `uv build`.
- [ ] Install the built wheel in a clean environment and run the CLI version/help smoke tests.
- [ ] Inspect package contents to ensure no credentials, local files, test secrets, or development-only files are included.
- [ ] Generate and review an SBOM and dependency vulnerability report.
- [ ] Verify the Git tag points to the exact commit whose CI passed.
- [ ] Publish checksums and release notes with the GitHub release.

## Publishing

- [ ] Configure PyPI Trusted Publishing for the repository and release workflow.
- [ ] Publish to TestPyPI first and verify installation from the built wheel.
- [ ] Publish to PyPI only after the license and release blockers are closed.
- [ ] Verify install, upgrade, and uninstall behavior on Windows and Linux.

## Current status

The CI pipeline builds the wheel and source distribution and smoke-tests installation of the wheel on Ubuntu/Python 3.13. This validates package construction, not a signed, reproducible, or published release. The license decision remains intentionally open.
