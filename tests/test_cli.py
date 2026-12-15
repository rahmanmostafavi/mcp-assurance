from typer.testing import CliRunner

from mcp_assurance.cli import app


def test_version_command() -> None:
    result = CliRunner().invoke(app, ["version"])
    assert result.exit_code == 0
    assert "MCP Assurance" in result.stdout
