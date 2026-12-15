"""Assessment rule interfaces and deterministic rule engine."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol

from mcp_assurance.models import Finding


class AssessmentRule(Protocol):
    """Contract implemented by every static assessment rule."""

    rule_id: str

    def evaluate(self, target: object) -> Iterable[Finding]:
        """Evaluate a target and yield zero or more findings."""


class RuleEngine:
    """Execute a stable set of rules and collect their findings."""

    def __init__(self, rules: Iterable[AssessmentRule]) -> None:
        self._rules = tuple(sorted(rules, key=lambda rule: rule.rule_id))
        identifiers = [rule.rule_id for rule in self._rules]
        if len(identifiers) != len(set(identifiers)):
            raise ValueError("Rule identifiers must be unique.")

    @property
    def rule_count(self) -> int:
        """Return the number of registered rules."""
        return len(self._rules)

    def run(self, target: object) -> list[Finding]:
        """Run all rules in stable order."""
        findings: list[Finding] = []
        for rule in self._rules:
            findings.extend(rule.evaluate(target))
        return sorted(findings, key=lambda item: (item.rule_id, item.asset, item.title))
