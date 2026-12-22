""""Tests for desktop findings filtering."""

from mcp_assurance.desktop_filtering import matching_finding_indices
from mcp_assurance.models import Finding, Severity


def _finding(
    rule_id: str,
    severity: Severity,
    *,
    asset: str = "server:test",
    references: list[str] | None = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=f"Finding {rule_id}",
        description="Test finding.",
        severity=severity,
        confidence=0.9,
        asset=asset,
        evidence=["Observed risky configuration"],
        remediation="Review the configuration.",
        references=references or [],
    )


def test_all_filter_preserves_original_finding_order() -> None:
    findings = [
        _finding("MCP-001", Severity.HIGH),
        _finding("MCP-002", Severity.LOW),
        _finding("MCP-003", Severity.HIGH),
    ]

    assert matching_finding_indices(findings, "All") == [0, 1, 2]


def test_severity_filter_returns_matching_original_indices() -> None:
    findings = [
        _finding("MCP-001", Severity.HIGH),
        _finding("MCP-002", Severity.LOW),
        _finding("MCP-003", Severity.HIGH),
    ]

    assert matching_finding_indices(findings, " high ") == [0, 2]
    assert matching_finding_indices(findings, "LOW") == [1]


def test_unknown_severity_filter_returns_no_findings() -> None:
    findings = [_finding("MCP-001", Severity.HIGH)]

    assert matching_finding_indices(findings, "UNKNOWN") == []


def test_text_query_is_case_insensitive_and_matches_rule_title_and_evidence() -> None:
    findings = [
        _finding("MCP-001", Severity.HIGH),
        _finding("MCP-002", Severity.LOW, asset="server:other"),
    ]

    assert matching_finding_indices(findings, "All", "mcp-001") == [0]
    assert matching_finding_indices(findings, "All", "OBSERVED RISKY") == [0, 1]
    assert matching_finding_indices(findings, "All", "server:other") == [1]


def test_text_query_matches_finding_references() -> None:
    findings = [
        _finding(
            "MCP-001",
            Severity.HIGH,
            references=["https://example.com/security/advisory"],
        ),
        _finding("MCP-002", Severity.LOW),
    ]

    assert matching_finding_indices(findings, "All", "EXAMPLE.COM/SECURITY") == [0]


def test_text_query_combines_with_severity_filter() -> None:
    findings = [
        _finding("MCP-001", Severity.HIGH),
        _finding("MCP-002", Severity.LOW),
        _finding("MCP-003", Severity.HIGH),
    ]

    assert matching_finding_indices(findings, "HIGH", "MCP-003") == [2]
    assert matching_finding_indices(findings, "LOW", "MCP-003") == []


def test_blank_text_query_does_not_change_severity_results() -> None:
    findings = [_finding("MCP-001", Severity.HIGH), _finding("MCP-002", Severity.LOW)]

    assert matching_finding_indices(findings, "All", "  ") == [0, 1]
