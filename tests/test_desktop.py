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


def test_smoke_test_initializes_and_destroys_tk_root(monkeypatch, capsys) -> None:
    calls: list[str] = []

    class FakeRoot:
        def withdraw(self) -> None:
            calls.append("withdraw")

        def update_idletasks(self) -> None:
            calls.append("update_idletasks")

        def destroy(self) -> None:
            calls.append("destroy")

    monkeypatch.setattr(desktop.tk, "Tk", lambda: FakeRoot())

    assert desktop.main(["--smoke-test"]) == 0
    assert calls == ["withdraw", "update_idletasks", "destroy"]
    assert "desktop runtime OK" in capsys.readouterr().out


def test_smoke_test_reports_tk_initialization_failure(monkeypatch, capsys) -> None:
    def fail_tk() -> None:
        raise desktop.tk.TclError("Tk runtime unavailable")

    monkeypatch.setattr(desktop.tk, "Tk", fail_tk)

    assert desktop.main(["--smoke-test"]) == 1
    assert "Tk runtime unavailable" in capsys.readouterr().err


def test_opening_new_configuration_clears_previous_assessment(monkeypatch) -> None:
    class FakeWidget:
        def __init__(self) -> None:
            self.configurations: list[dict[str, object]] = []

        def configure(self, **kwargs: object) -> None:
            self.configurations.append(kwargs)

    class FakeFindings(FakeWidget):
        def __init__(self) -> None:
            super().__init__()
            self.deleted: list[str] = []

        def get_children(self) -> tuple[str, ...]:
            return ("old-finding",)

        def delete(self, item: str) -> None:
            self.deleted.append(item)

    class FakeDetails(FakeWidget):
        def __init__(self) -> None:
            super().__init__()
            self.deleted: list[tuple[str, str]] = []

        def delete(self, start: str, end: str) -> None:
            self.deleted.append((start, end))

    window = desktop.AssuranceWindow.__new__(desktop.AssuranceWindow)
    window.config_path = None
    window.result = object()
    window.path_label = FakeWidget()
    window.scan_button = FakeWidget()
    window.status_label = FakeWidget()
    window.summary_label = FakeWidget()
    window.export_button = FakeWidget()
    window.findings = FakeFindings()
    window.details = FakeDetails()
    monkeypatch.setattr(desktop.filedialog, "askopenfilename", lambda **_kwargs: "new.json")

    window.open_config()

    assert window.config_path == desktop.Path("new.json")
    assert window.result is None
    assert window.findings.deleted == ["old-finding"]
    assert window.details.deleted == [("1.0", desktop.tk.END)]
    assert window.export_button.configurations == [{"state": desktop.tk.DISABLED}]
    assert window.summary_label.configurations == [
        {"text": "Run assessment to inspect this configuration."}
    ]


def test_failed_rescan_clears_previous_assessment(monkeypatch) -> None:
    class FakeWidget:
        def __init__(self) -> None:
            self.configurations: list[dict[str, object]] = []

        def configure(self, **kwargs: object) -> None:
            self.configurations.append(kwargs)

    class FakeFindings(FakeWidget):
        def __init__(self) -> None:
            super().__init__()
            self.deleted: list[str] = []

        def get_children(self) -> tuple[str, ...]:
            return ("old-finding",)

        def delete(self, item: str) -> None:
            self.deleted.append(item)

    class FakeDetails(FakeWidget):
        def __init__(self) -> None:
            super().__init__()
            self.deleted: list[tuple[str, str]] = []

        def delete(self, start: str, end: str) -> None:
            self.deleted.append((start, end))

    window = desktop.AssuranceWindow.__new__(desktop.AssuranceWindow)
    window.root = object()
    window.config_path = desktop.Path("invalid.json")
    window.result = object()
    window.status_label = FakeWidget()
    window.summary_label = FakeWidget()
    window.export_button = FakeWidget()
    window.findings = FakeFindings()
    window.details = FakeDetails()
    errors: list[tuple[str, str]] = []

    def fail_scan(_path: desktop.Path) -> None:
        raise OSError("read failed")

    monkeypatch.setattr(desktop, "scan_file", fail_scan)
    monkeypatch.setattr(
        desktop.messagebox,
        "showerror",
        lambda title, message, **_kwargs: errors.append((title, message)),
    )

    window.run_scan()

    assert window.result is None
    assert window.findings.deleted == ["old-finding"]
    assert window.details.deleted == [("1.0", desktop.tk.END)]
    assert window.export_button.configurations == [{"state": desktop.tk.DISABLED}]
    assert window.status_label.configurations == [
        {"text": "Assessment running"},
        {"text": "Assessment failed"},
    ]
    assert errors == [("Assessment failed", "read failed")]
