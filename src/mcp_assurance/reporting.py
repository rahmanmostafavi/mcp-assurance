"""Machine-readable report formatters."""

from __future__ import annotations

from typing import Any

from mcp_assurance import __version__
from mcp_assurance.models import Finding, ScanResult, Severity

_SARIF_LEVELS = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}


def _sarif_rule(finding: Finding) -> dict[str, Any]:
    """Build the SARIF rule descriptor for one finding."""
    return {
        "id": finding.rule_id,
        "name": finding.rule_id,
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.description},
        "help": {"text": finding.remediation},
        "defaultConfiguration": {"level": _SARIF_LEVELS[finding.severity]},
        "properties": {"security-severity": _security_severity(finding.severity)},
    }


def _security_severity(severity: Severity) -> str:
    """Return the conventional SARIF security-severity score."""
    return {
        Severity.INFO: "0.0",
        Severity.LOW: "3.0",
        Severity.MEDIUM: "5.0",
        Severity.HIGH: "7.5",
        Severity.CRITICAL: "9.5",
    }[severity]


def to_sarif(result: ScanResult) -> dict[str, Any]:
    """Convert a scan result to a deterministic SARIF 2.1.0 document."""
    findings = sorted(
        result.findings,
        key=lambda item: (item.rule_id, item.asset, item.title),
    )
    rules_by_id: dict[str, Finding] = {}
    for finding in findings:
        rules_by_id.setdefault(finding.rule_id, finding)

    rules = [_sarif_rule(rules_by_id[rule_id]) for rule_id in sorted(rules_by_id)]
    results = [
        {
            "ruleId": finding.rule_id,
            "level": _SARIF_LEVELS[finding.severity],
            "message": {"text": finding.description},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.asset},
                    }
                }
            ],
            "properties": {
                "confidence": finding.confidence,
                "evidence": finding.evidence,
                "remediation": finding.remediation,
                "severity": finding.severity.value,
            },
        }
        for finding in findings
    ]

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "MCP Assurance",
                        "version": result.scanner_version or __version__,
                        "informationUri": "https://github.com/rahmanmostafavi/mcp-assurance",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "target": result.target,
                    "checksRun": result.checks_run,
                    "findingCount": result.finding_count,
                },
            }
        ],
    }
