# Signed and Reproducible Packaging Plan

## Status

This is a proposal for staged implementation, not a claim that packages are currently signed or reproducible. The current release pipeline creates wheel and source distributions, SHA-256 checksums, a CycloneDX SBOM, and GitHub build-provenance attestations. Provenance describes build origin; it is not a signature over the package bytes or proof of a reproducible build.

## Goals

- Let users verify artifact integrity and the trusted build identity.
- Make the build environment and inputs explicit and reviewable.
- Demonstrate byte-for-byte reproducibility before making that claim.
- Keep releases manually reviewed and published; do not make tag creation or release publication automatic.

## Proposed stages

### Stage 1 — Define and stabilize inputs

- Keep the package version and release tag synchronized.
- Require a clean, reviewed source commit and locked dependencies.
- Pin the Python version, uv version, build backend and build dependencies.
- Record runner image and relevant build environment details.
- Inspect wheel and sdist contents for unexpected files, paths, or secrets.

**Acceptance:** a release manifest records source commit, tag, toolchain versions, dependency-lock revision, artifact names, and hashes.

### Stage 2 — Reproducibility experiment

- Build the wheel and sdist twice from the same commit in clean, independent environments.
- Use the same documented toolchain and controlled environment variables (including `SOURCE_DATE_EPOCH` where supported).
- Compare artifact SHA-256 hashes; if they differ, inspect archive metadata, timestamps, generated files, and backend behavior.
- Repeat on separate runners; do not treat two builds on the same mutable workspace as independent evidence.
- Document any remaining nondeterminism and whether it is acceptable.

**Acceptance:** repeated independent builds produce byte-identical artifacts, or the project explicitly records that reproducibility has not been achieved. Do not label the output reproducible until this gate passes.

### Stage 3 — Artifact authenticity

- Continue publishing GitHub build-provenance attestations and provide a precise verification command.
- Evaluate package-level signing (for example, Sigstore-based signing) only after defining the identity trust model, keyless identity constraints, verification UX, and recovery/rotation policy.
- If Windows installers are introduced with the desktop edition, separately evaluate Authenticode signing, certificate custody, timestamping, and verification.
- Keep checksums as corruption detection, not identity proof.

**Acceptance:** documented verification succeeds for a release artifact and rejects an artifact with a mismatched repository, workflow identity, source ref, or digest. Signing is only considered implemented after the verification path is exercised end-to-end.

### Stage 4 — Release gate and user documentation

- Add reproducibility comparison and signing verification to the release workflow only after the experiment is stable.
- Fail the release job on a mismatch or failed verification.
- Attach the build manifest, SBOM, checksums, provenance, and signatures (if adopted) to the draft release.
- Update installation guidance and release checklist with commands tested against actual artifacts.

## Out of scope for this plan

- Creating a version tag, draft release, or published release.
- Publishing to PyPI.
- Claiming security certification.
- Claiming that provenance alone is a cryptographic package signature.
- Claiming reproducibility before independent artifact comparisons pass.

## Decision points

The project maintainer must eventually select the signing identity model and determine whether package-level signing is needed for the Python CLI, Windows installer, or both. This document does not make that decision or establish a release date.
