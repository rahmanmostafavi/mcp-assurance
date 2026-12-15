import json

from mcp_assurance.models import Finding, ScanResult, Severity
from mcp_assurance.reporting import to_html, to_sarif


def test_sarif_report_contains_rules_results_and_evidence() -> None:
    finding = Finding(
        rule_id="MCP-CFG-001",
        title="Literal credential detected",
        description="A credential-like value is configured literally.",
        severity=Severity.HIGH,
        confidence=0.95,
        asset="config.json",
        evidence=["Environment key: API_TOKEN"],
        remediation="Use a secret store or environment reference.",
    )
    result = ScanResult(
        scanner_version="0.1.0",
        target="config.json",
        findings=[finding],
        checks_run=4,
    )

    report = to_sarif(result)

    assert report["version"] == "2.1.0"
    run = report["runs"][0]
    assert run["tool"]["driver"]["rules"][0]["id"] == "MCP-CFG-001"
    assert run["results"][0]["level"] == "error"
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "config.json"
    )
    assert run["results"][0]["properties"]["evidence"] == ["Environment key: API_TOKEN"]
    json.dumps(report)


def test_sarif_report_is_deterministic_and_deduplicates_rule_descriptors() -> None:
    findings = [
        Finding(
            rule_id="MCP-CFG-002",
            title="Shell command string",
            description="A shell command string is configured.",
            severity=Severity.MEDIUM,
            confidence=0.8,
            asset=asset,
            remediation="Avoid shell command strings.",
        )
        for asset in ("z.json", "a.json")
    ]
    result = ScanResult(scanner_version="0.1.0", target="multiple", findings=findings)

    first = to_sarif(result)
    second = to_sarif(result)

    assert first == second
    assert len(first["runs"][0]["tool"]["driver"]["rules"]) == 1
    assert [
        item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for item in first["runs"][0]["results"]
    ] == ["a.json", "z.json"]


def test_sarif_severity_mapping() -> None:
    severities = [
        (Severity.INFO, "note"),
        (Severity.LOW, "note"),
        (Severity.MEDIUM, "warning"),
        (Severity.HIGH, "error"),
        (Severity.CRITICAL, "error"),
    ]
    for severity, expected in severities:
        finding = Finding(
            rule_id="MCP-TEST-001",
            title="Test",
            description="Test finding.",
            severity=severity,
            confidence=1.0,
            asset="fixture.json",
            remediation="Review.",
        )
        result = ScanResult(scanner_version="0.1.0", target="fixture.json", findings=[finding])
        assert to_sarif(result)["runs"][0]["results"][0]["level"] == expected


def test_html_report_contains_findings_and_escapes_untrusted_content() -> None:
    finding = Finding(
        rule_id="MCP-CFG-001",
        title='<script>alert("x")</script>',
        description="A credential-like value is configured literally.",
        severity=Severity.HIGH,
        confidence=0.95,
        asset='config"<img src=x>',
        evidence=["Environment key: API_TOKEN", "<script>bad()</script>"],
        remediation="Use a secret store.",
        references=["https://example.com/security"],
    )
    result = ScanResult(
        scanner_version="0.1.0",
        target='workspace"<svg onload=alert(1)>',
        findings=[finding],
        checks_run=4,
    )

    report = to_html(result)

    assert "<!doctype html>" in report
    assert "MCP-CFG-001" in report
    assert "&lt;script&gt;" in report
    assert "&lt;img" in report
    assert "&lt;svg" in report
    assert '<script>alert("x")</script>' not in report
    assert 'href="https://example.com/security"' in report


def test_html_report_handles_empty_findings() -> None:
    result = ScanResult(scanner_version="0.1.0", target="empty.json")

    report = to_html(result)

    assert "No findings were detected." in report
    assert "Findings</strong><br>0" in report
