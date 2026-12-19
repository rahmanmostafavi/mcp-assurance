"""Tests for desktop presentation helpers."""

from mcp_assurance.desktop import format_finding_details
from mcp_assurance.models import Finding, Severity


def test_format_finding_details_includes_evidence_and_remediation() -> None:
    finding = Finding(
        rule_id="MCP-TEST-001",
        title="Remote endpoint detected",
        description="The configuration contains a non-loopback HTTP endpoint.",
        severity=Severity.HIGH,
        confidence=0.9,
        asset="server:example",
        evidence=["https://mcp.example.test/mcp"],
        remediation="Review the endpoint and require an approved secure transport.",
    )

    details = format_finding_details(finding)

    assert "Remote endpoint detected" in details
    assert "MCP-TEST-001" in details
    assert "https://mcp.example.test/mcp" in details
    assert "Review the endpoint" in details
    assert "90%" in details
