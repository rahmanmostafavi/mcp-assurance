# Runtime and Platform Compatibility

## Python and operating systems

MCP Assurance requires **Python 3.12 or newer**, as declared in `pyproject.toml`.

The automated CI matrix currently validates the project on:

| Python | Windows | Ubuntu |
|---|---:|---:|
| 3.12 | Tested | Tested |
| 3.13 | Tested | Tested |

These are the environments covered by the project's current automated test matrix. Other Python versions and operating systems, including macOS, are not currently part of that matrix and should be treated as **not verified by project CI**. This does not necessarily mean they cannot work.

## Quality gates

The CI matrix runs the project's lint, formatting, static type checking, dependency audit, unit tests, package build/smoke tests, and CLI smoke checks where configured. The repository also runs CodeQL analysis and pinned SDK interoperability jobs.

A passing CI run establishes that the checked code passed those automated checks in the listed environments. It is not a guarantee of defect-free behavior, security, or compatibility with every MCP implementation.

## MCP SDK interoperability

The exact SDK versions and the scope of each interoperability fixture are maintained in the [MCP Protocol Compatibility Matrix](PROTOCOL_COMPATIBILITY.md). SDK tests are smoke/interoperability checks for documented flows, not complete protocol certification.

## Stability and releases

The project is in early development. Package version `0.1.0` is the current development version. CLI behavior, report schemas, and internal APIs may change before a stable release. Check the [Changelog](../CHANGELOG.md) and release notes for user-visible changes and migration guidance.

## Support boundary

The project provides a command-line toolkit and an initial Tkinter desktop preview launched with `mcp-assurance-desktop`. A Windows one-file executable is built in CI and receives an automated bundled Python/Tcl/Tk startup smoke test. This does not replace manual testing on a clean Windows installation; the artifact is unsigned and is not an installer. Enterprise capabilities described in the README are roadmap items, not current product features.
