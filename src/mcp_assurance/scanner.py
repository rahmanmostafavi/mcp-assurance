"""High-level static MCP configuration scanning."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from mcp_assurance import __version__
from mcp_assurance.config import ConfigDocument, load_config
from mcp_assurance.config_rules import evaluate_config
from mcp_assurance.models import ScanResult


def scan_document(document: ConfigDocument) -> ScanResult:
    """Assess a parsed configuration using deterministic static rules."""
    started = datetime.now(UTC)
    findings = list(evaluate_config(document))
    return ScanResult(
        scanner_version=__version__,
        target=document.source,
        started_at=started,
        completed_at=datetime.now(UTC),
        findings=findings,
        checks_run=4 * len(document.servers),
    )


def scan_file(path: Path) -> ScanResult:
    """Scan an explicitly selected configuration file."""
    return scan_document(load_config(path))
