"""Typed domain models shared by assessment components."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    """Normalized finding severity."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Finding(BaseModel):
    """An explainable, evidence-backed assessment result."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    rule_id: str = Field(min_length=3, max_length=64, pattern=r"^[A-Z][A-Z0-9_-]+$")
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=4000)
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    asset: str = Field(min_length=1, max_length=1000)
    evidence: list[str] = Field(default_factory=list)
    remediation: str = Field(min_length=1, max_length=4000)
    references: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScanResult(BaseModel):
    """Deterministic result envelope for one assessment run."""

    model_config = ConfigDict(extra="forbid")

    scanner_version: str
    target: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    findings: list[Finding] = Field(default_factory=list)
    checks_run: int = Field(default=0, ge=0)

    @property
    def finding_count(self) -> int:
        """Return the number of findings."""
        return len(self.findings)
