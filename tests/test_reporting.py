import json

from mcp_assurance.models import Finding, ScanResult, Severity
from mcp_assurance.protocol import ProtocolIssue, ProtocolValidationResult
from mcp_assurance.reporting import to_csv, to_html, to_protocol_sarif, to_protocol_text, to_sarif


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


def test_protocol_sarif_report_contains_stable_rules_and_message_indexes() -> None:
    result = ProtocolValidationResult(
        valid=False,
        messages_checked=3,
        checks_run=5,
        issues=(
            ProtocolIssue(
                message_index=2,
                code="MCP-TOOLS-001",
                message="tools/list result must contain a tools array.",
            ),
            ProtocolIssue(
                message_index=1,
                code="MCP-STATELESS-003",
                message="Client requests must include params._meta.",
            ),
            ProtocolIssue(
                message_index=0,
                code="MCP-TOOLS-001",
                message="tools/list result must contain a tools array.",
            ),
        ),
    )

    report = to_protocol_sarif(result, target="capture.json")
    run = report["runs"][0]

    assert report["version"] == "2.1.0"
    assert run["tool"]["driver"]["name"] == "MCP Assurance Protocol Validator"
    assert [rule["id"] for rule in run["tool"]["driver"]["rules"]] == [
        "MCP-STATELESS-003",
        "MCP-TOOLS-001",
    ]
    assert [item["properties"]["messageIndex"] for item in run["results"]] == [0, 1, 2]
    assert all(item["level"] == "error" for item in run["results"])
    assert all(
        item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "capture.json"
        for item in run["results"]
    )
    assert run["properties"] == {
        "target": "capture.json",
        "valid": False,
        "messagesChecked": 3,
        "checksRun": 5,
        "issueCount": 3,
    }
    json.dumps(report)


def test_protocol_sarif_report_is_deterministic() -> None:
    result = ProtocolValidationResult(
        valid=False,
        messages_checked=1,
        checks_run=1,
        issues=(
            ProtocolIssue(
                message_index=0,
                code="JSONRPC-001",
                message="Message must declare jsonrpc='2.0'.",
            ),
        ),
    )

    assert to_protocol_sarif(result, target="capture.json") == to_protocol_sarif(
        result,
        target="capture.json",
    )


def test_protocol_text_report_is_deterministic_and_summarizes_issues() -> None:
    result = ProtocolValidationResult(
        valid=False,
        messages_checked=4,
        checks_run=6,
        issues=(
            ProtocolIssue(message_index=3, code="MCP-TOOLS-001", message="Missing tools array."),
            ProtocolIssue(message_index=1, code="JSONRPC-001", message="Missing JSON-RPC marker."),
        ),
    )

    report = to_protocol_text(result)

    assert report.splitlines() == [
        "MCP protocol validation: FAIL",
        "Messages checked: 4",
        "Checks run: 6",
        "Issues: 2",
        "Issue details:",
        "  - message[1] JSONRPC-001: Missing JSON-RPC marker.",
        "  - message[3] MCP-TOOLS-001: Missing tools array.",
    ]
    assert report == to_protocol_text(result)


def test_protocol_text_report_summarizes_valid_transcript() -> None:
    result = ProtocolValidationResult(valid=True, messages_checked=5, checks_run=6)
    expected = "\n".join(
        [
            "MCP protocol validation: PASS",
            "Messages checked: 5",
            "Checks run: 6",
            "Issues: 0",
        ]
    )

    assert to_protocol_text(result) == expected



def test_csv_report_is_deterministic_and_escapes_spreadsheet_formulas() -> None:
    import csv
    from io import StringIO

    finding = Finding(
        rule_id="MCP-CFG-001",
        title="=HYPERLINK(\"https://evil.example\",\"open\")",
        description="A potentially unsafe finding.",
        severity=Severity.HIGH,
        confidence=0.9,
        asset="@SUM(1+1)",
        evidence=["+cmd|' /C calc'!A0"],
        remediation="Review the configuration.",
        references=["https://example.test"],
    )
    result = ScanResult(
        scanner_version="0.1.0",
        target="fixture.json",
        findings=[finding],
        checks_run=4,
    )

    report = to_csv(result)
    rows = list(csv.reader(StringIO(report)))

    assert rows[0] == [
        "Rule ID",
        "Severity",
        "Confidence",
        "Title",
        "Asset",
        "Description",
        "Evidence",
        "Remediation",
        "References",
    ]
    assert rows[1][1] == "HIGH"
    assert rows[1][2] == "90%"
    assert rows[1][3].startswith("'=")
    assert rows[1][4].startswith("'@")
    assert rows[1][6].startswith("'+")
    assert report == to_csv(result)
