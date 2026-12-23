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
        references=["https://docs.example.test/security-guidance"],
    )

    details = desktop.format_finding_details(finding)

    assert "Remote endpoint detected" in details
    assert "MCP-TEST-001" in details
    assert "https://mcp.example.test/mcp" in details
    assert "Review the endpoint" in details
    assert "90%" in details
    assert "References" in details
    assert "https://docs.example.test/security-guidance" in details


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


def test_successful_scan_populates_findings_and_enables_export(monkeypatch) -> None:
    class FakeWidget:
        def __init__(self) -> None:
            self.configurations: list[dict[str, object]] = []

        def configure(self, **kwargs: object) -> None:
            self.configurations.append(kwargs)

    class FakeFindings(FakeWidget):
        def __init__(self) -> None:
            super().__init__()
            self.inserted: list[dict[str, object]] = []

        def get_children(self) -> tuple[str, ...]:
            return ()

        def insert(
            self,
            _parent: str,
            _index: str,
            *,
            iid: str,
            values: tuple[str, str, str, str],
        ) -> None:
            self.inserted.append({"iid": iid, "values": values})

        def delete(self, _item: str) -> None:
            return

    class FakeDetails(FakeWidget):
        def delete(self, _start: str, _end: str) -> None:
            return

    finding = Finding(
        rule_id="MCP-TEST-002",
        title="Credential-like value",
        description="A literal credential-like value was found.",
        severity=Severity.HIGH,
        confidence=0.95,
        asset="server:example",
        evidence=["API_KEY is set"],
        remediation="Load the credential from a secure environment source.",
    )
    result = desktop.ScanResult(
        scanner_version="0.1.0",
        target="valid.json",
        findings=[finding],
        checks_run=5,
    )
    window = desktop.AssuranceWindow.__new__(desktop.AssuranceWindow)
    window.config_path = desktop.Path("valid.json")
    window.result = None
    window.status_label = FakeWidget()
    window.summary_label = FakeWidget()
    window.export_button = FakeWidget()
    window.findings = FakeFindings()
    window.details = FakeDetails()
    monkeypatch.setattr(desktop, "scan_file", lambda _path: result)

    window.run_scan()

    assert window.result is result
    assert window.findings.inserted == [
        {
            "iid": "0",
            "values": (
                "HIGH",
                "MCP-TEST-002",
                "Credential-like value",
                "server:example",
            ),
        }
    ]
    assert window.summary_label.configurations[-1] == {"text": "5 checks · 1 finding · showing 1"}
    assert window.status_label.configurations[-1] == {"text": "Assessment complete"}
    assert window.export_button.configurations[-1] == {"state": desktop.tk.NORMAL}


def test_export_report_writes_json_sarif_and_html(monkeypatch, tmp_path) -> None:
    class FakeStatus:
        def __init__(self) -> None:
            self.configurations: list[dict[str, object]] = []

        def configure(self, **kwargs: object) -> None:
            self.configurations.append(kwargs)

    finding = Finding(
        rule_id="MCP-TEST-003",
        title="Remote endpoint",
        description="A remote endpoint uses unencrypted HTTP.",
        severity=Severity.HIGH,
        confidence=0.9,
        asset="server:example",
        evidence=["http://example.test/mcp"],
        remediation="Use HTTPS for remote endpoints.",
    )
    result = desktop.ScanResult(
        scanner_version="0.1.0",
        target="config.json",
        findings=[finding],
        checks_run=3,
    )
    window = desktop.AssuranceWindow.__new__(desktop.AssuranceWindow)
    window.result = result
    window.status_label = FakeStatus()

    expected_markers = {
        ".json": '"scanner_version": "0.1.0"',
        ".sarif": '"version": "2.1.0"',
        ".html": "<!doctype html>",
        ".csv": "Rule ID,Severity",
    }
    for suffix, marker in expected_markers.items():
        destination = tmp_path / f"report{suffix}"
        monkeypatch.setattr(
            desktop.filedialog,
            "asksaveasfilename",
            lambda _destination=destination, **_kwargs: str(_destination),
        )

        window.export_report()

        assert marker in destination.read_text(encoding="utf-8")

    assert len(window.status_label.configurations) == len(expected_markers)


def test_desktop_shortcuts_invoke_actions_and_consume_events() -> None:
    registered: dict[str, object] = {}
    calls: list[str] = []

    class FakeRoot:
        def bind_all(self, sequence: str, callback: object) -> None:
            registered[sequence] = callback

    class FakeWindow:
        def open_config(self) -> None:
            calls.append("open")

        def run_scan(self) -> None:
            calls.append("scan")

        def export_report(self) -> None:
            calls.append("export")

        def copy_finding_details(self) -> None:
            calls.append("copy")

        def focus_search(self) -> None:
            calls.append("focus_search")

    desktop.bind_desktop_shortcuts(FakeRoot(), FakeWindow())

    assert set(registered) == {
        "<Control-o>",
        "<Control-r>",
        "<Control-e>",
        "<Control-c>",
        "<Control-f>",
        "<F5>",
    }
    assert registered["<Control-o>"](object()) == "break"
    assert registered["<Control-r>"](object()) == "break"
    assert registered["<Control-e>"](object()) == "break"
    assert registered["<Control-c>"](object()) == "break"
    assert registered["<Control-f>"](object()) == "break"
    assert registered["<F5>"](object()) == "break"
    assert calls == ["open", "scan", "export", "copy", "focus_search", "scan"]


def test_escape_clears_search_query_and_refreshes_findings() -> None:
    class FakeVariable:
        def __init__(self, value: str) -> None:
            self.value = value

        def get(self) -> str:
            return self.value

        def set(self, value: str) -> None:
            self.value = value

    window = desktop.AssuranceWindow.__new__(desktop.AssuranceWindow)
    window.search_query = FakeVariable("credential")
    refreshes: list[bool] = []
    window._populate_findings = lambda: refreshes.append(True)

    assert window.clear_search(object()) == "break"
    assert window.search_query.get() == ""
    assert refreshes == [True]


def test_refreshing_findings_clears_stale_details() -> None:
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
            return ("previous-selection",)

        def delete(self, item: str) -> None:
            self.deleted.append(item)

    class FakeDetails(FakeWidget):
        def __init__(self) -> None:
            super().__init__()
            self.deleted: list[tuple[str, str]] = []

        def delete(self, start: str, end: str) -> None:
            self.deleted.append((start, end))

    class FakeVariable:
        def __init__(self, value: str) -> None:
            self.value = value

        def get(self) -> str:
            return self.value

    window = desktop.AssuranceWindow.__new__(desktop.AssuranceWindow)
    window.result = desktop.ScanResult(
        scanner_version="0.1.0",
        target="config.json",
        findings=[],
        checks_run=2,
    )
    window.findings = FakeFindings()
    window.details = FakeDetails()
    window.summary_label = FakeWidget()
    window.severity_filter = FakeVariable("HIGH")
    window.search_query = FakeVariable("credential")

    window._populate_findings()

    assert window.findings.deleted == ["previous-selection"]
    assert window.details.deleted == [("1.0", desktop.tk.END)]
    assert window.details.configurations == [
        {"state": desktop.tk.NORMAL},
        {"state": desktop.tk.DISABLED},
    ]


def test_copy_finding_details_copies_selected_finding(monkeypatch) -> None:
    finding = Finding(
        rule_id="MCP-TEST-004",
        title="Sensitive configuration",
        description="A credential value is exposed.",
        severity=Severity.HIGH,
        confidence=0.9,
        asset="server:example",
        evidence=["TOKEN is configured"],
        remediation="Use a secure environment source.",
    )
    window = desktop.AssuranceWindow.__new__(desktop.AssuranceWindow)
    window.result = desktop.ScanResult(
        scanner_version="0.1.0", target="config.json", findings=[finding], checks_run=1
    )
    window.findings = type("FakeFindings", (), {"selection": lambda self: ("0",)})()
    clipboard: list[str] = []
    window.root = type(
        "FakeRoot",
        (),
        {
            "clipboard_clear": lambda self: clipboard.clear(),
            "clipboard_append": lambda self, value: clipboard.append(value),
        },
    )()
    window.status_label = type(
        "FakeStatus", (), {"configure": lambda self, **kwargs: setattr(self, "last", kwargs)}
    )()

    window.copy_finding_details()

    assert clipboard == [desktop.format_finding_details(finding)]
    assert window.status_label.last == {"text": "Finding details copied"}


def test_copy_finding_details_without_selection_does_not_touch_clipboard() -> None:
    window = desktop.AssuranceWindow.__new__(desktop.AssuranceWindow)
    window.result = desktop.ScanResult(
        scanner_version="0.1.0", target="config.json", findings=[], checks_run=1
    )
    window.findings = type("FakeFindings", (), {"selection": lambda self: ()})()
    window.root = object()
    window.status_label = type(
        "FakeStatus", (), {"configure": lambda self, **kwargs: setattr(self, "last", kwargs)}
    )()

    window.copy_finding_details()

    assert window.status_label.last == {"text": "Select a finding to copy"}


def test_sort_findings_sorts_visible_rows_and_toggles_direction() -> None:
    class FakeFindings:
        def __init__(self) -> None:
            self.rows = {
                "0": {"severity": "LOW", "title": "Zulu"},
                "1": {"severity": "CRITICAL", "title": "Alpha"},
                "2": {"severity": "HIGH", "title": "Beta"},
            }
            self.order = ["0", "1", "2"]

        def set(self, item: str, column: str) -> str:
            return self.rows[item][column]

        def get_children(self, _parent: str = "") -> tuple[str, ...]:
            return tuple(self.order)

        def move(self, item: str, _parent: str, position: int) -> None:
            self.order.remove(item)
            self.order.insert(position, item)

    window = desktop.AssuranceWindow.__new__(desktop.AssuranceWindow)
    window.findings = FakeFindings()

    window.sort_findings("severity")

    assert window.findings.order == ["1", "2", "0"]

    window.sort_findings("title")

    assert window.findings.order == ["1", "2", "0"]

    window.sort_findings("title")

    assert window.findings.order == ["0", "2", "1"]


def test_populating_findings_retains_active_sort_direction() -> None:
    class FakeFindings:
        def __init__(self) -> None:
            self.rows: dict[str, dict[str, str]] = {}
            self.order: list[str] = []
            self.headings: dict[str, str] = {}

        def get_children(self, _parent: str = "") -> tuple[str, ...]:
            return tuple(self.order)

        def delete(self, item: str) -> None:
            self.order.remove(item)
            self.rows.pop(item)

        def insert(
            self,
            _parent: str,
            _index: str,
            *,
            iid: str,
            values: tuple[str, str, str, str],
        ) -> None:
            self.rows[iid] = dict(zip(("severity", "rule", "title", "asset"), values, strict=True))
            self.order.append(iid)

        def set(self, item: str, column: str) -> str:
            return self.rows[item][column]

        def move(self, item: str, _parent: str, position: int) -> None:
            self.order.remove(item)
            self.order.insert(position, item)

        def heading(self, column: str, *, text: str) -> None:
            self.headings[column] = text

    class FakeVariable:
        def __init__(self, value: str) -> None:
            self.value = value

        def get(self) -> str:
            return self.value

    window = desktop.AssuranceWindow.__new__(desktop.AssuranceWindow)
    window.result = desktop.ScanResult(
        scanner_version="0.1.0",
        target="config.json",
        findings=[
            Finding(
                rule_id="MCP-LOW-001",
                title="Low finding",
                description="Low risk",
                severity=Severity.LOW,
                confidence=0.8,
                asset="asset-low",
                evidence=[],
                remediation="Review",
            ),
            Finding(
                rule_id="MCP-HIGH-001",
                title="High finding",
                description="High risk",
                severity=Severity.HIGH,
                confidence=0.9,
                asset="asset-high",
                evidence=[],
                remediation="Fix",
            ),
        ],
        checks_run=2,
    )
    window.findings = FakeFindings()
    window.details = type(
        "FakeDetails",
        (),
        {
            "configure": lambda self, **_kwargs: None,
            "delete": lambda self, _start, _end: None,
        },
    )()
    window.summary_label = type("FakeLabel", (), {"configure": lambda self, **_kwargs: None})()
    window.severity_filter = FakeVariable("All")
    window.search_query = FakeVariable("")
    window._column_headings = {
        "severity": ("Severity", 95),
        "rule": ("Rule ID", 150),
        "title": ("Finding", 280),
        "asset": ("Affected asset", 360),
    }
    window._active_sort_column = "severity"
    window._sort_reverse = {"severity": True}

    window._populate_findings()

    assert window.findings.order == ["0", "1"]
    assert window.findings.headings["severity"] == "Severity ▼"


def test_format_finding_details_omits_empty_references_section() -> None:
    finding = Finding(
        rule_id="MCP-TEST-005",
        title="Local endpoint",
        description="The endpoint is loopback-only.",
        severity=Severity.INFO,
        confidence=0.99,
        asset="server:local",
        evidence=["127.0.0.1"],
        remediation="No action required.",
    )

    details = desktop.format_finding_details(finding)

    assert "127.0.0.1" in details
    assert "No action required." in details
    assert "References" not in details


def test_export_report_handles_atomic_write_failure(monkeypatch, tmp_path) -> None:
    class FakeStatus:
        def __init__(self) -> None:
            self.configurations: list[dict[str, object]] = []

        def configure(self, **kwargs: object) -> None:
            self.configurations.append(kwargs)

    window = desktop.AssuranceWindow.__new__(desktop.AssuranceWindow)
    window.result = desktop.ScanResult(
        scanner_version="0.1.0", target="config.json", findings=[], checks_run=1
    )
    window.root = object()
    window.status_label = FakeStatus()
    destination = tmp_path / "report.json"
    errors: list[tuple[str, str]] = []
    monkeypatch.setattr(
        desktop.filedialog,
        "asksaveasfilename",
        lambda **_kwargs: str(destination),
    )

    def fail_temporary_file(**_kwargs: object) -> None:
        raise OSError("disk is full")

    monkeypatch.setattr(desktop.tempfile, "NamedTemporaryFile", fail_temporary_file)
    monkeypatch.setattr(
        desktop.messagebox,
        "showerror",
        lambda title, message, **_kwargs: errors.append((title, message)),
    )

    window.export_report()

    assert not destination.exists()
    assert errors == [("Export failed", "disk is full")]
    assert window.status_label.configurations == [{"text": "Export failed"}]
