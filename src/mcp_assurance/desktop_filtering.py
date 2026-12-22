""""Pure helpers for desktop findings filtering."""

from __future__ import annotations

from collections.abc import Sequence

from mcp_assurance.models import Finding


def matching_finding_indices(
    findings: Sequence[Finding], severity: str, query: str = ""
) -> list[int]:
    """Return original indices matching severity and a case-insensitive text query."""
    normalized_severity = severity.strip().upper()
    normalized_query = query.strip().casefold()
    matches: list[int] = []

    for index, finding in enumerate(findings):
        if normalized_severity != "ALL" and finding.severity.value.upper() != normalized_severity:
            continue
        searchable_text = " ".join(
            (
                finding.rule_id,
                finding.title,
                finding.description,
                finding.asset,
                finding.remediation,
                *finding.evidence,
                *finding.references,
            )
        ).casefold()
        if normalized_query and normalized_query not in searchable_text:
            continue
        matches.append(index)

    return matches
