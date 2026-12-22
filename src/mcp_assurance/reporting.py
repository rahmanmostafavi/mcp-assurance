"""Machine-readable report formatters."""

from __future__ import annotations

from html import escape
from typing import Any

from mcp_assurance import __version__
from mcp_assurance.models import Finding, ScanResult, Severity
from mcp_assurance.protocol import ProtocolValidationResult

_SARIF_LEVELS = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}


def _csv_safe_cell(value: str) -> str:
    """Prevent spreadsheet formula execution from untrusted report values."""
    if value.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
        return "'" + value
    if value.startswith(("\t", "\r")):
        return "'" + value
    return value


def to_csv(result: ScanResult) -> str:
    """Render deterministic CSV findings, neutralizing spreadsheet formulas."""
    import csv
    from io import StringIO

    findings = sorted(
        result.findings,
        key=lambda item: (item.rule_id, item.asset, item.title),
    )
    output = StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(
        (
            "Rule ID",
            "Severity",
            "Confidence",
            "Title",
            "Asset",
            "Description",
            "Evidence",
            "Remediation",
            "References",
        )
    )
    for finding in findings:
        writer.writerow(
            _csv_safe_cell(value)
            for value in (
                finding.rule_id,
                finding.severity.value.upper(),
                f"{finding.confidence:.0%}",
                finding.title,
                finding.asset,
                finding.description,
                "\n".join(finding.evidence),
                finding.remediation,
                "\n".join(finding.references),
            )
        )
    return output.getvalue()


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


def to_html(result: ScanResult) -> str:
    """Render a self-contained HTML report with escaped untrusted content."""
    findings = sorted(
        result.findings,
        key=lambda item: (item.rule_id, item.asset, item.title),
    )
    cards: list[str] = []
    for finding in findings:
        evidence = "".join(f"<li>{escape(item, quote=True)}</li>" for item in finding.evidence)
        evidence_section = f"<ul>{evidence}</ul>" if evidence else "<p>No evidence details.</p>"
        references = "".join(
            f'<li><a href="{escape(item, quote=True)}" rel="noopener noreferrer">'
            f"{escape(item, quote=True)}</a></li>"
            for item in finding.references
            if item.startswith(("https://", "http://"))
        )
        reference_section = f"<h3>References</h3><ul>{references}</ul>" if references else ""
        cards.append(
            f'<article class="finding severity-{finding.severity.value}">'
            f'<div class="finding-heading"><span class="severity">'
            f"{escape(finding.severity.value.upper())}</span>"
            f"<code>{escape(finding.rule_id, quote=True)}</code></div>"
            f"<h2>{escape(finding.title, quote=True)}</h2>"
            f"<p>{escape(finding.description, quote=True)}</p>"
            f'<p class="asset">Asset: <code>{escape(finding.asset, quote=True)}</code></p>'
            f"<h3>Evidence</h3>{evidence_section}"
            f"<h3>Remediation</h3><p>{escape(finding.remediation, quote=True)}</p>"
            f"{reference_section}</article>"
        )

    content = "".join(cards) if cards else '<p class="empty">No findings were detected.</p>'
    target = escape(result.target, quote=True)
    version = escape(result.scanner_version, quote=True)
    generated = result.completed_at.isoformat() if result.completed_at else "Unavailable"
    generated = escape(generated, quote=True)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MCP Assurance — Scan Report</title>
<style>
:root {{ color-scheme: light; font-family: system-ui, sans-serif; }}
body {{ margin: 0; background: #f4f6f8; color: #17212b; }}
main {{ max-width: 960px; margin: 0 auto; padding: 2rem 1rem 4rem; }}
header, .finding {{ background: #fff; border: 1px solid #dce2e8; border-radius: 12px; }}
header {{ padding: 1.5rem; margin-bottom: 1.25rem; }}
h1 {{ margin-top: 0; }} h2 {{ margin-bottom: .4rem; }}
.meta {{ display: grid; grid-template-columns: repeat(auto-fit,minmax(180px,1fr)); gap: .8rem; }}
.meta div {{ background: #f4f6f8; padding: .8rem; border-radius: 8px; overflow-wrap: anywhere; }}
.finding {{ padding: 1.25rem; margin: 1rem 0; border-left: 5px solid #82909c; }}
.severity-critical, .severity-high {{ border-left-color: #b42318; }}
.severity-medium {{ border-left-color: #b7791f; }}
.severity-low {{ border-left-color: #2870a8; }}
.finding-heading {{ display: flex; gap: .8rem; align-items: center; }}
.severity {{ font-size: .75rem; font-weight: 700; letter-spacing: .04em; }}
code {{ overflow-wrap: anywhere; }} .asset {{ color: #526170; }}
.empty {{ background: #fff; padding: 1.5rem; border-radius: 10px; }}
a {{ color: #175cd3; }} li {{ margin: .25rem 0; }}
</style>
</head>
<body><main>
<header><h1>MCP Assurance — Scan Report</h1>
<div class="meta">
<div><strong>Target</strong><br>{target}</div>
<div><strong>Scanner version</strong><br>{version}</div>
<div><strong>Checks run</strong><br>{result.checks_run}</div>
<div><strong>Findings</strong><br>{result.finding_count}</div>
<div><strong>Completed</strong><br>{generated}</div>
</div></header>
<section aria-label="Scan findings">{content}</section>
<footer>
<p>Generated by MCP Assurance. Findings are assessment indicators, not a security
certification.</p>
</footer>
</main></body></html>
"""


def to_protocol_sarif(result: ProtocolValidationResult, *, target: str) -> dict[str, Any]:
    """Convert offline protocol issues to a deterministic SARIF 2.1.0 document."""
    issues = sorted(
        result.issues,
        key=lambda item: (item.code, item.message_index, item.message),
    )
    issues_by_code: dict[str, str] = {}
    for issue in issues:
        issues_by_code.setdefault(issue.code, issue.message)

    rules = [
        {
            "id": code,
            "name": code,
            "shortDescription": {"text": f"MCP protocol validation issue: {code}"},
            "fullDescription": {"text": description},
            "defaultConfiguration": {"level": "error"},
            "properties": {"category": "protocol-validation"},
        }
        for code, description in sorted(issues_by_code.items())
    ]
    results = [
        {
            "ruleId": issue.code,
            "level": "error",
            "message": {"text": issue.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": target},
                    }
                }
            ],
            "properties": {
                "messageIndex": issue.message_index,
                "category": "protocol-validation",
            },
        }
        for issue in sorted(
            result.issues,
            key=lambda item: (item.message_index, item.code, item.message),
        )
    ]

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "MCP Assurance Protocol Validator",
                        "version": __version__,
                        "informationUri": "https://github.com/rahmanmostafavi/mcp-assurance",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "target": target,
                    "valid": result.valid,
                    "messagesChecked": result.messages_checked,
                    "checksRun": result.checks_run,
                    "issueCount": len(result.issues),
                },
            }
        ],
    }


def to_protocol_text(result: ProtocolValidationResult) -> str:
    """Render a concise, deterministic human-readable protocol validation summary."""
    status = "PASS" if result.valid else "FAIL"
    lines = [
        f"MCP protocol validation: {status}",
        f"Messages checked: {result.messages_checked}",
        f"Checks run: {result.checks_run}",
        f"Issues: {len(result.issues)}",
    ]
    if result.issues:
        lines.append("Issue details:")
        for issue in sorted(
            result.issues,
            key=lambda item: (item.message_index, item.code, item.message),
        ):
            lines.append(f"  - message[{issue.message_index}] {issue.code}: {issue.message}")
    return "\n".join(lines)
