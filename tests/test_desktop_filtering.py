"""Tests for desktop finding severity filtering."""

from mcp_assurance.desktop_filtering import matching_finding_indices
from mcp_assurance.models import Finding, Severity


def _finding(rule_id: str, severity: Severity) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=f"Finding {rule_id}",
        description="Test finding.",
        severity=severity,
        confidence=0.9,
        asset="server:test",
        evidence=[],
        remediation="Review the configuration.",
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
