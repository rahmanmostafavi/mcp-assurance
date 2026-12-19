import json

from typer.testing import CliRunner

import mcp_assurance.cli as cli_module
from mcp_assurance.cli import app


def test_version_command() -> None:
    result = CliRunner().invoke(app, ["version"])
    assert result.exit_code == 0
    assert "MCP Assurance" in result.stdout


def test_scan_command_writes_sarif_report(tmp_path) -> None:
    config = tmp_path / "mcp.json"
    output = tmp_path / "report.sarif"
    config.write_text(
        '{"mcpServers": {"demo": {"command": "node", "args": ["server.js"]}}}',
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        app, ["scan", str(config), "--format", "sarif", "--output", str(output)]
    )

    assert result.exit_code == 0
    report = output.read_text(encoding="utf-8")
    assert '"version": "2.1.0"' in report
    assert '"runs": [' in report
    assert report.endswith("\n")


def test_scan_command_rejects_unknown_report_format(tmp_path) -> None:
    config = tmp_path / "mcp.json"
    config.write_text('{"mcpServers": {}}', encoding="utf-8")

    result = CliRunner().invoke(app, ["scan", str(config), "--format", "xml"])

    assert result.exit_code == 2
    assert "Unsupported report format" in result.stdout


def test_scan_command_reports_malformed_ipv6_url_as_config_error(tmp_path) -> None:
    config = tmp_path / "mcp.json"
    config.write_text(
        '{"mcpServers":{"remote":{"type":"http","url":"http://[::1"}}}',
        encoding="utf-8",
    )

    result = CliRunner().invoke(app, ["scan", str(config)])

    assert result.exit_code == 2
    assert "Configuration error:" in result.stdout
    assert "Traceback" not in result.stdout


def test_inventory_command_creates_snapshot(tmp_path) -> None:
    manifest = tmp_path / "manifest.json"
    output = tmp_path / "snapshot.json"
    manifest.write_text(
        '{"schema_version": 1, "servers": [{"name": "demo", "tools": [{"name": "lookup"}]}]}',
        encoding="utf-8",
    )
    result = CliRunner().invoke(app, ["inventory", str(manifest), "--output", str(output)])
    assert result.exit_code == 0
    rendered = output.read_text(encoding="utf-8")
    assert '"name": "lookup"' in rendered
    assert rendered.endswith("\n")
    assert not rendered.endswith("\\n")


def _write_diff_snapshots(tmp_path):
    from mcp_assurance.inventory import InventoryManifest, build_snapshot

    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    before_snapshot = build_snapshot(InventoryManifest(servers=[]))
    before.write_text(before_snapshot.model_dump_json(), encoding="utf-8")
    after.write_text(
        build_snapshot(
            InventoryManifest.model_validate(
                {"servers": [{"name": "demo", "tools": [{"name": "lookup"}]}]}
            )
        ).model_dump_json(),
        encoding="utf-8",
    )
    return before, after


def test_diff_command_reports_added_tool(tmp_path) -> None:
    before, after = _write_diff_snapshots(tmp_path)
    output = tmp_path / "diff.json"
    result = CliRunner().invoke(app, ["diff", str(before), str(after), "--output", str(output)])
    assert result.exit_code == 0
    rendered = output.read_text(encoding="utf-8")
    assert '"change": "added"' in rendered
    assert rendered.endswith("\n")
    assert not rendered.endswith("\\n")


def test_diff_fail_on_drift_returns_one_and_writes_report(tmp_path) -> None:
    before, after = _write_diff_snapshots(tmp_path)
    output = tmp_path / "drift.json"
    result = CliRunner().invoke(
        app, ["diff", str(before), str(after), "--output", str(output), "--fail-on-drift"]
    )
    assert result.exit_code == 1
    assert output.exists()
    assert '"change": "added"' in output.read_text(encoding="utf-8")
    assert "Drift detected" in result.stdout
    assert "not proof of malicious activity" in result.stdout


def test_diff_fail_on_drift_returns_zero_without_drift(tmp_path) -> None:
    from mcp_assurance.inventory import InventoryManifest, build_snapshot

    snapshot = build_snapshot(InventoryManifest(servers=[]))
    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    before.write_text(snapshot.model_dump_json(), encoding="utf-8")
    after.write_text(snapshot.model_dump_json(), encoding="utf-8")

    result = CliRunner().invoke(app, ["diff", str(before), str(after), "--fail-on-drift"])
    assert result.exit_code == 0


def test_diff_invalid_snapshot_keeps_error_exit_code_two(tmp_path) -> None:
    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    before.write_text("{invalid", encoding="utf-8")
    after.write_text("{}", encoding="utf-8")

    result = CliRunner().invoke(app, ["diff", str(before), str(after), "--fail-on-drift"])
    assert result.exit_code == 2


def test_scan_severity_gate_fails_at_or_above_threshold(tmp_path) -> None:
    config = tmp_path / "mcp.json"
    output = tmp_path / "report.json"
    config.write_text(
        '{"mcpServers": {"demo": {"command": "sh", "args": ["-c", "run"]}}}',
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        app, ["scan", str(config), "--fail-on-severity", "medium", "--output", str(output)]
    )

    assert result.exit_code == 1
    assert output.exists()
    assert "Policy gate failed" in result.stdout


def test_scan_severity_gate_passes_when_findings_are_below_threshold(tmp_path) -> None:
    config = tmp_path / "mcp.json"
    config.write_text(
        '{"mcpServers": {"demo": {"command": "node", "args": ["server.js"]}}}',
        encoding="utf-8",
    )

    result = CliRunner().invoke(app, ["scan", str(config), "--fail-on-severity", "critical"])

    assert result.exit_code == 0


def test_scan_severity_gate_rejects_invalid_threshold(tmp_path) -> None:
    config = tmp_path / "mcp.json"
    config.write_text('{"mcpServers": {}}', encoding="utf-8")

    result = CliRunner().invoke(app, ["scan", str(config), "--fail-on-severity", "urgent"])

    assert result.exit_code == 2
    assert "Invalid severity threshold" in result.stdout


def test_scan_command_applies_policy_file(tmp_path) -> None:
    config = tmp_path / "mcp.json"
    policy = tmp_path / "policy.json"
    config.write_text(
        '{"mcpServers": {"demo": {"command": "sh", "args": ["-c", "run"]}}}',
        encoding="utf-8",
    )
    policy.write_text(
        '{"schema_version": 1, "fail_on_severity": "medium"}',
        encoding="utf-8",
    )

    result = CliRunner().invoke(app, ["scan", str(config), "--policy", str(policy)])

    assert result.exit_code == 1
    assert "matched the scan policy" in result.stdout


def test_scan_command_policy_can_fail_on_specific_rule_id(tmp_path) -> None:
    config = tmp_path / "mcp.json"
    policy = tmp_path / "policy.json"
    config.write_text(
        '{"mcpServers": {"demo": {"command": "sh", "args": ["-c", "run"]}}}',
        encoding="utf-8",
    )
    policy.write_text(
        '{"schema_version": 1, "fail_on_rule_ids": ["MCP-CFG-002"]}',
        encoding="utf-8",
    )

    result = CliRunner().invoke(app, ["scan", str(config), "--policy", str(policy)])

    assert result.exit_code == 1


def test_scan_command_rejects_combined_policy_and_severity_option(tmp_path) -> None:
    config = tmp_path / "mcp.json"
    policy = tmp_path / "policy.json"
    config.write_text('{"mcpServers": {}}', encoding="utf-8")
    policy.write_text('{"schema_version": 1}', encoding="utf-8")

    result = CliRunner().invoke(
        app, ["scan", str(config), "--policy", str(policy), "--fail-on-severity", "high"]
    )

    assert result.exit_code == 2
    assert "Use either --policy" in result.stdout


def test_protocol_probe_reads_only_explicit_bearer_environment_variable(monkeypatch) -> None:
    token = "secret.bearer.token"
    monkeypatch.setenv("MCP_TEST_BEARER_TOKEN", token)
    captured = {}

    def fake_probe(url, allowed_hosts, **kwargs):
        captured.update(kwargs)
        return {"authorization_headers_sent": kwargs["bearer_token"] is not None}

    monkeypatch.setattr(cli_module, "run_read_only_probe", fake_probe)
    result = CliRunner().invoke(
        app,
        [
            "protocol-probe",
            "https://mcp.example.com/mcp",
            "--allow-network",
            "--allow-host",
            "mcp.example.com",
            "--bearer-token-env",
            "MCP_TEST_BEARER_TOKEN",
        ],
    )

    assert result.exit_code == 0
    assert captured["bearer_token"] == token
    assert token not in result.stdout
    assert "Authorization header will be sent." in result.stdout


def test_protocol_probe_does_not_read_environment_token_without_opt_in(monkeypatch) -> None:
    token = "secret.bearer.token"
    monkeypatch.setenv("MCP_TEST_BEARER_TOKEN", token)
    captured = {}

    def fake_probe(url, allowed_hosts, **kwargs):
        captured.update(kwargs)
        return {"authorization_headers_sent": kwargs["bearer_token"] is not None}

    monkeypatch.setattr(cli_module, "run_read_only_probe", fake_probe)
    result = CliRunner().invoke(
        app,
        [
            "protocol-probe",
            "https://mcp.example.com/mcp",
            "--allow-network",
            "--allow-host",
            "mcp.example.com",
        ],
    )

    assert result.exit_code == 0
    assert captured["bearer_token"] is None
    assert token not in result.stdout
    assert "No authorization" in result.stdout
    assert "header will be sent." in result.stdout


def test_protocol_validate_writes_sarif_before_protocol_failure(tmp_path) -> None:
    output = tmp_path / "protocol.sarif"
    result = CliRunner().invoke(
        app,
        [
            "protocol-validate",
            "tests/fixtures/protocol-invalid-lifecycle.json",
            "--format",
            "sarif",
            "--output",
            str(output),
        ],
    )

    assert result.exit_code == 1
    assert output.exists()
    rendered = output.read_text(encoding="utf-8")
    assert rendered.endswith("\n")
    assert not rendered.endswith("\\n")
    report = json.loads(rendered)
    assert report["version"] == "2.1.0"
    assert report["runs"][0]["results"]
    assert report["runs"][0]["results"][0]["ruleId"] == "MCP-LIFECYCLE-001"
    assert "SARIF protocol report written" in result.stdout


def test_protocol_validate_rejects_unsupported_report_format() -> None:
    result = CliRunner().invoke(
        app,
        [
            "protocol-validate",
            "tests/fixtures/protocol-valid.json",
            "--format",
            "xml",
        ],
    )

    assert result.exit_code == 2
    assert "Unsupported protocol report format" in result.stdout


def test_protocol_validate_writes_text_summary_before_protocol_failure(tmp_path) -> None:
    output = tmp_path / "protocol.txt"
    result = CliRunner().invoke(
        app,
        [
            "protocol-validate",
            "tests/fixtures/protocol-invalid-lifecycle.json",
            "--format",
            "text",
            "--output",
            str(output),
        ],
    )

    assert result.exit_code == 1
    rendered = output.read_text(encoding="utf-8")
    assert rendered.startswith("MCP protocol validation: FAIL\n")
    assert "Issues: " in rendered
    assert "Issue details:" in rendered
    assert rendered.endswith("\n")
    assert "TEXT protocol report written" in result.stdout


def test_protocol_validate_prints_text_summary_for_valid_transcript() -> None:
    result = CliRunner().invoke(
        app,
        [
            "protocol-validate",
            "tests/fixtures/protocol-valid.json",
            "--format",
            "text",
        ],
    )

    assert result.exit_code == 0
    assert "MCP protocol validation: PASS" in result.stdout
    assert "Messages checked: 5" in result.stdout
    assert "Issues: 0" in result.stdout
