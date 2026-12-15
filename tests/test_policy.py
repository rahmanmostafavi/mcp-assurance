import pytest

from mcp_assurance.models import Severity
from mcp_assurance.policy import PolicyParseError, ScanPolicy, load_policy


def test_policy_defaults_to_no_gate() -> None:
    policy = ScanPolicy()
    assert policy.schema_version == 1
    assert policy.fail_on_severity is None
    assert policy.fail_on_rule_ids == ()


def test_load_policy_reads_severity_and_rule_ids(tmp_path) -> None:
    path = tmp_path / "policy.json"
    path.write_text(
        '{"schema_version": 1, "fail_on_severity": "high", '
        '"fail_on_rule_ids": ["MCP-CFG-001"]}',
        encoding="utf-8",
    )

    policy = load_policy(path)

    assert policy.fail_on_severity is Severity.HIGH
    assert policy.fail_on_rule_ids == ("MCP-CFG-001",)


@pytest.mark.parametrize(
    "content",
    [
        '{"schema_version": 2}',
        '{"schema_version": 1, "unknown": true}',
        '{"schema_version": 1, "fail_on_severity": "urgent"}',
        '{"schema_version": 1, "fail_on_rule_ids": ["bad id"]}',
        '{"schema_version": 1, "fail_on_rule_ids": ["MCP-CFG-001", "MCP-CFG-001"]}',
        '{"schema_version": 1, "schema_version": 1}',
    ],
)
def test_load_policy_rejects_invalid_policy(tmp_path, content: str) -> None:
    path = tmp_path / "policy.json"
    path.write_text(content, encoding="utf-8")

    with pytest.raises(PolicyParseError):
        load_policy(path)


def test_load_policy_rejects_oversized_file(tmp_path) -> None:
    path = tmp_path / "policy.json"
    path.write_text(" " * 65_537, encoding="utf-8")

    with pytest.raises(PolicyParseError, match="size limit"):
        load_policy(path)
