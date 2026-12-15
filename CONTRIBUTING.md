# Contributing

## Development setup

- Python 3.12+
- uv

    uv sync --all-groups
    uv run pytest
    uv run ruff check .
    uv run ruff format --check .
    uv run mypy src

## Contribution expectations

- Keep rules deterministic and evidence-based.
- Add tests for every behavior change.
- Never add a check that launches configured commands or invokes tools in static mode.
- Do not commit credentials, tokens, private configuration, or real customer data.
- Document false-positive risks and limitations for security rules.
- Keep public APIs typed and documented.

## Pull requests

Explain the threat or user problem, the implementation, tests executed, compatibility impact, and known limitations.
