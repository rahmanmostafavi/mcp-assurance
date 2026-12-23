"""Tkinter desktop interface for local MCP configuration assessment."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import tkinter as tk
from collections.abc import Sequence
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from mcp_assurance.config import ConfigParseError
from mcp_assurance.desktop_filtering import matching_finding_indices
from mcp_assurance.desktop_summary import format_findings_summary
from mcp_assurance.models import Finding, ScanResult
from mcp_assurance.reporting import to_csv, to_html, to_sarif
from mcp_assurance.scanner import scan_file


def format_finding_details(finding: Finding) -> str:
    """Format one finding for the desktop details pane."""
    evidence = "\n".join(f"  • {item}" for item in finding.evidence) or "  None"
    references = "\n".join(f"  • {item}" for item in finding.references)
    reference_section = f"\n\nReferences\n{references}" if references else ""
    return (
        f"{finding.title}\n"
        f"Rule: {finding.rule_id}\n"
        f"Severity: {finding.severity.value.upper()}\n"
        f"Confidence: {finding.confidence:.0%}\n"
        f"Asset: {finding.asset}\n\n"
        f"{finding.description}\n\n"
        f"Evidence\n{evidence}\n\n"
        f"Remediation\n{finding.remediation}"
        f"{reference_section}"
    )


def bind_desktop_shortcuts(root: tk.Tk, window: AssuranceWindow) -> None:
    """Register app-wide keyboard shortcuts and consume their key events."""
    shortcuts = {
        "<Control-o>": window.open_config,
        "<Control-r>": window.run_scan,
        "<Control-e>": window.export_report,
        "<Control-c>": window.copy_finding_details,
        "<Control-f>": window.focus_search,
        "<F5>": window.run_scan,
    }
    for sequence, action in shortcuts.items():

        def handle_shortcut(_event: object, callback: object = action) -> str:
            if callable(callback):
                callback()
            return "break"

        root.bind_all(sequence, handle_shortcut)


def _run_smoke_test() -> int:
    """Check that the packaged Python and Tcl/Tk runtimes can be initialized."""
    root: tk.Tk | None = None
    try:
        root = tk.Tk()
        root.withdraw()
        root.update_idletasks()
    except tk.TclError as exc:
        print(f"Desktop runtime check failed: {exc}", file=sys.stderr)
        return 1
    finally:
        if root is not None:
            root.destroy()
    print("MCP Assurance desktop runtime OK")
    return 0


class AssuranceWindow:
    """Small, local-first desktop shell around the existing scanner."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("MCP Assurance")
        self.root.geometry("1040x680")
        self.root.minsize(760, 500)
        self.config_path: Path | None = None
        self.result: ScanResult | None = None
        self.severity_filter = tk.StringVar(value="All")
        self.search_query = tk.StringVar(value="")
        self._build_ui()
        bind_desktop_shortcuts(self.root, self)

    def _build_ui(self) -> None:
        container = ttk.Frame(self.root, padding=16)
        container.pack(fill=tk.BOTH, expand=True)

        header = ttk.Frame(container)
        header.pack(fill=tk.X)
        ttk.Label(header, text="MCP Assurance", font=("Segoe UI", 19, "bold")).pack(side=tk.LEFT)
        ttk.Label(
            header,
            text="Local static assessment · No server execution or network access",
        ).pack(side=tk.RIGHT, padx=(12, 0))

        actions = ttk.Frame(container)
        actions.pack(fill=tk.X, pady=(18, 10))
        self.path_label = ttk.Label(actions, text="No configuration selected", anchor=tk.W)
        self.path_label.pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(actions, text="Open configuration…", command=self.open_config).pack(
            side=tk.LEFT, padx=4
        )
        self.scan_button = ttk.Button(
            actions, text="Run assessment", command=self.run_scan, state=tk.DISABLED
        )
        self.scan_button.pack(side=tk.LEFT, padx=4)
        self.export_button = ttk.Button(
            actions, text="Export report…", command=self.export_report, state=tk.DISABLED
        )
        self.export_button.pack(side=tk.LEFT, padx=4)

        summary = ttk.Frame(container)
        summary.pack(fill=tk.X, pady=(0, 10))
        self.summary_label = ttk.Label(summary, text="Select a JSON or JSONC configuration.")
        self.summary_label.pack(side=tk.LEFT)
        ttk.Label(summary, text="Severity:").pack(side=tk.RIGHT, padx=(8, 4))
        severity_selector = ttk.Combobox(
            summary,
            textvariable=self.severity_filter,
            values=("All", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"),
            state="readonly",
            width=10,
        )
        severity_selector.pack(side=tk.RIGHT, padx=4)
        severity_selector.bind("<<ComboboxSelected>>", self.filter_findings)
        ttk.Label(summary, text="Search:").pack(side=tk.RIGHT, padx=(8, 4))
        self.search_entry = ttk.Entry(summary, textvariable=self.search_query, width=24)
        self.search_entry.pack(side=tk.RIGHT, padx=4)
        self.search_entry.bind("<KeyRelease>", self.filter_findings)
        self.search_entry.bind("<Escape>", self.clear_search)
        self.status_label = ttk.Label(summary, text="Ready", foreground="#526170")
        self.status_label.pack(side=tk.RIGHT, padx=(8, 0))

        body = ttk.Panedwindow(container, orient=tk.VERTICAL)
        body.pack(fill=tk.BOTH, expand=True)

        table_frame = ttk.Frame(body)
        columns = ("severity", "rule", "title", "asset")
        self.findings = ttk.Treeview(table_frame, columns=columns, show="headings", height=12)
        self._column_headings = {
            "severity": ("Severity", 95),
            "rule": ("Rule ID", 150),
            "title": ("Finding", 280),
            "asset": ("Affected asset", 360),
        }
        self._sort_reverse: dict[str, bool] = {}
        self._active_sort_column: str | None = None
        for column, (heading, width) in self._column_headings.items():

            def sort_column(selected_column: str = column) -> None:
                self.sort_findings(selected_column)

            self.findings.heading(column, text=heading, command=sort_column)
            self.findings.column(column, width=width, minwidth=70, stretch=True)
        scrollbar = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.findings.yview)
        self.findings.configure(yscrollcommand=scrollbar.set)
        self.findings.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.findings.bind("<<TreeviewSelect>>", self.show_details)
        body.add(table_frame, weight=3)

        details_frame = ttk.LabelFrame(body, text="Finding details", padding=8)
        self.details = tk.Text(details_frame, height=9, wrap=tk.WORD, state=tk.DISABLED)
        details_scroll = ttk.Scrollbar(
            details_frame, orient=tk.VERTICAL, command=self.details.yview
        )
        self.details.configure(yscrollcommand=details_scroll.set)
        self.details.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        details_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        body.add(details_frame, weight=2)

        ttk.Label(
            container,
            text=(
                "Shortcuts: Ctrl+O open · Ctrl+R/F5 assess · Ctrl+E export · Ctrl+C copy finding. "
                "Assessment does not certify security."
            ),
            foreground="#526170",
        ).pack(anchor=tk.W, pady=(10, 0))

    def open_config(self) -> None:
        selected = filedialog.askopenfilename(
            title="Select MCP configuration",
            filetypes=(("JSON configuration", "*.json *.jsonc"), ("All files", "*.*")),
        )
        if selected:
            self.config_path = Path(selected)
            self._clear_assessment()
            self.path_label.configure(text=str(self.config_path))
            self.scan_button.configure(state=tk.NORMAL)
            self.status_label.configure(text="Configuration selected")

    def _clear_assessment(self) -> None:
        """Discard results belonging to the previously selected configuration."""
        self.result = None
        for item in self.findings.get_children():
            self.findings.delete(item)
        self._clear_details()
        self.summary_label.configure(text="Run assessment to inspect this configuration.")
        self.export_button.configure(state=tk.DISABLED)

    def _clear_details(self) -> None:
        """Clear the details pane when its selected finding is no longer visible."""
        self.details.configure(state=tk.NORMAL)
        self.details.delete("1.0", tk.END)
        self.details.configure(state=tk.DISABLED)

    def run_scan(self) -> None:
        if self.config_path is None:
            return
        self._clear_assessment()
        self.status_label.configure(text="Assessment running")
        try:
            result = scan_file(self.config_path)
        except (ConfigParseError, OSError, UnicodeError) as exc:
            messagebox.showerror("Assessment failed", str(exc), parent=self.root)
            self.status_label.configure(text="Assessment failed")
            return

        self.result = result
        self._populate_findings()

        self.status_label.configure(text="Assessment complete")
        self.export_button.configure(state=tk.NORMAL)

    def focus_search(self) -> None:
        """Move keyboard focus to the findings search field."""
        self.search_entry.focus_set()

    def clear_search(self, _event: object = None) -> str:
        """Clear the search query and refresh the findings table."""
        self.search_query.set("")
        self._populate_findings()
        return "break"

    def filter_findings(self, _event: object = None) -> None:
        """Refresh the findings table using severity and search filters."""
        self._populate_findings()

    def _populate_findings(self) -> None:
        """Render findings matching the active severity and text filters."""
        for item in self.findings.get_children():
            self.findings.delete(item)
        self._clear_details()
        if self.result is None:
            return
        severity_variable = getattr(self, "severity_filter", None)
        severity = severity_variable.get() if severity_variable is not None else "All"
        query_variable = getattr(self, "search_query", None)
        query = query_variable.get() if query_variable is not None else ""
        matching_indices = matching_finding_indices(self.result.findings, severity, query)
        self.summary_label.configure(
            text=format_findings_summary(
                self.result.checks_run,
                self.result.finding_count,
                len(matching_indices),
            )
        )
        for index in matching_indices:
            finding = self.result.findings[index]
            self.findings.insert(
                "",
                tk.END,
                iid=str(index),
                values=(
                    finding.severity.value.upper(),
                    finding.rule_id,
                    finding.title,
                    finding.asset,
                ),
            )
        active_sort_column = getattr(self, "_active_sort_column", None)
        if active_sort_column is not None:
            sort_states = getattr(self, "_sort_reverse", {})
            self._apply_findings_sort(
                active_sort_column,
                sort_states.get(active_sort_column, False),
            )

    def sort_findings(self, column: str) -> None:
        """Sort visible findings and toggle the selected column's direction."""
        sort_states = getattr(self, "_sort_reverse", {})
        sort_reverse = sort_states.get(column, False)
        sort_states[column] = not sort_reverse
        self._sort_reverse = sort_states
        self._active_sort_column = column
        self._apply_findings_sort(column, sort_reverse)

    def _apply_findings_sort(self, column: str, sort_reverse: bool) -> None:
        """Apply a sort direction without changing the stored toggle state."""
        severity_rank = {
            "CRITICAL": 0,
            "HIGH": 1,
            "MEDIUM": 2,
            "LOW": 3,
            "INFO": 4,
        }

        def sort_key(item: str) -> tuple[int | str, ...]:
            value = self.findings.set(item, column)
            if column == "severity":
                return (severity_rank.get(value.upper(), len(severity_rank)),)
            return (value.casefold(),)

        items = sorted(self.findings.get_children(""), key=sort_key, reverse=sort_reverse)
        for position, item in enumerate(items):
            self.findings.move(item, "", position)

        heading_method = getattr(self.findings, "heading", None)
        column_headings = getattr(self, "_column_headings", {})
        if callable(heading_method):
            for selected_column, (heading, _width) in column_headings.items():
                indicator = ""
                if selected_column == column:
                    indicator = " ▼" if sort_reverse else " ▲"
                heading_method(selected_column, text=f"{heading}{indicator}")

    def show_details(self, _event: object) -> None:
        if self.result is None:
            return
        selection = self.findings.selection()
        if not selection:
            return
        finding = self.result.findings[int(selection[0])]
        self.details.configure(state=tk.NORMAL)
        self.details.delete("1.0", tk.END)
        self.details.insert("1.0", format_finding_details(finding))
        self.details.configure(state=tk.DISABLED)

    def copy_finding_details(self) -> None:
        """Copy the selected finding details to the system clipboard."""
        if self.result is None:
            return
        selection = self.findings.selection()
        if not selection:
            self.status_label.configure(text="Select a finding to copy")
            return
        finding = self.result.findings[int(selection[0])]
        details = format_finding_details(finding)
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(details)
        except tk.TclError as exc:
            messagebox.showerror("Clipboard failed", str(exc), parent=self.root)
            self.status_label.configure(text="Copy failed")
            return
        self.status_label.configure(text="Finding details copied")

    def export_report(self) -> None:
        if self.result is None:
            return
        selected = filedialog.asksaveasfilename(
            title="Export assessment report",
            defaultextension=".json",
            filetypes=(
                ("JSON report", "*.json"),
                ("SARIF report", "*.sarif"),
                ("HTML report", "*.html"),
                ("CSV spreadsheet", "*.csv"),
            ),
        )
        if not selected:
            return
        destination = Path(selected)
        suffix = destination.suffix.lower()
        if suffix == ".csv":
            report = to_csv(self.result)
        elif suffix == ".html":
            report = to_html(self.result)
        elif suffix == ".sarif":
            report = json.dumps(to_sarif(self.result), indent=2, ensure_ascii=False)
        else:
            report = self.result.model_dump_json(indent=2)
        temporary_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                newline="",
                dir=destination.parent,
                prefix=f".{destination.name}.",
                suffix=".tmp",
                delete=False,
            ) as temporary_file:
                temporary_path = Path(temporary_file.name)
                temporary_file.write(report + "\n")
            temporary_path.replace(destination)
        except OSError as exc:
            if temporary_path is not None:
                try:
                    temporary_path.unlink(missing_ok=True)
                except OSError:
                    pass
            messagebox.showerror("Export failed", str(exc), parent=self.root)
            self.status_label.configure(text="Export failed")
            return
        self.status_label.configure(text=f"Report saved: {destination.name}")


def main(argv: Sequence[str] | None = None) -> int:
    """Launch the MCP Assurance desktop application."""
    parser = argparse.ArgumentParser(description="MCP Assurance desktop application")
    parser.add_argument(
        "--smoke-test",
        action="store_true",
        help="verify the packaged Python and Tcl/Tk runtimes, then exit",
    )
    args = parser.parse_args(argv)
    if args.smoke_test:
        return _run_smoke_test()

    root = tk.Tk()
    AssuranceWindow(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
