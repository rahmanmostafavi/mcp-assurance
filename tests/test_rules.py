import pytest

from mcp_assurance.models import Finding, Severity
from mcp_assurance.rules import RuleEngine


class EmptyRule:
    rule_id = "MCP002"

    def evaluate(self, target: object) -> list[Finding]:
        return []


class FindingRule:
    rule_id = "MCP001"

    def evaluate(self, target: object) -> list[Finding]:
        return [
            Finding(
                rule_id=self.rule_id,
                title="Finding",
                description="Test evidence.",
                severity=Severity.LOW,
                confidence=1.0,
                asset=str(target),
                remediation="Fix the test fixture.",
            )
        ]


def test_engine_orders_rules_and_findings_deterministically() -> None:
    engine = RuleEngine([EmptyRule(), FindingRule()])
    findings = engine.run("sample")
    assert engine.rule_count == 2
    assert [finding.rule_id for finding in findings] == ["MCP001"]


def test_engine_rejects_duplicate_rule_ids() -> None:
    with pytest.raises(ValueError, match="unique"):
        RuleEngine([EmptyRule(), EmptyRule()])
