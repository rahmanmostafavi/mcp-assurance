"""Pure helpers for desktop findings filtering."""

from __future__ import annotations

from collections.abc import Sequence

from mcp_assurance.models import Finding


def matching_finding_indices(findings: Sequence[Finding], severity: str) -> list[int]:
    """Return source indices matching a severity filter; All preserves order."""
    normalized = severity.strip().upper()
    if normalized == "ALL":
        return list(range(len(findings)))
    return [
        index
        for index, finding in enumerate(findings)
        if finding.severity.value.upper() == normalized
    ]
