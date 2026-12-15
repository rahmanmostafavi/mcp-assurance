from mcp_assurance.models import Finding, ScanResult, Severity


def test_finding_accepts_complete_evidence_contract() -> None:
    finding = Finding(
        rule_id="MCP001",
        title="Example finding",
        description="A test finding.",
        severity=Severity.MEDIUM,
        confidence=0.9,
        asset="fixture.json",
        remediation="Review the configuration.",
    )
    assert finding.severity is Severity.MEDIUM
    assert finding.evidence == []


def test_scan_result_counts_findings() -> None:
    result = ScanResult(scanner_version="0.1.0", target="fixture.json")
    assert result.finding_count == 0
    assert result.checks_run == 0
