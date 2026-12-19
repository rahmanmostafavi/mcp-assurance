"""Tests for desktop presentation and packaged-runtime helpers."""

from mcp_assurance import desktop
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

    details = desktop.format_finding_details(finding)

    assert "Remote endpoint detected" in details
    assert "MCP-TEST-001" in details
    assert "https://mcp.example.test/mcp" in details
    assert "Review the endpoint" in details
    assert "90%" in details


def test_smoke_test_initializes_tcl_runtime(monkeypatch, capsys) -> None:
    initialized = False

    def initialize_tcl() -> object:
        nonlocal initialized
        initialized = True
        return object()

    monkeypatch.setattr(desktop.tk, "Tcl", initialize_tcl)

    assert desktop.main(["--smoke-test"]) == 0
    assert initialized
    assert "desktop runtime OK" in capsys.readouterr().out


def test_smoke_test_reports_tcl_initialization_failure(monkeypatch, capsys) -> None:
    def fail_tcl() -> None:
        raise desktop.tk.TclError("Tcl runtime unavailable")

    monkeypatch.setattr(desktop.tk, "Tcl", fail_tcl)

    assert desktop.main(["--smoke-test"]) == 1
    assert "Tcl runtime unavailable" in capsys.readouterr().err
