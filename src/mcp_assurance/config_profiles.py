"""Explicit metadata for supported MCP configuration format profiles.

These profiles identify the structural format selected by the parser. They do
not claim that every client version or every optional field is compatible.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ConfigProfile:
    """Stable identity and provenance for one recognized configuration format."""

    profile_id: str
    revision: str
    status: str
    source_url: str


_CONFIG_PROFILES: dict[str, ConfigProfile] = {
    "mcpServers": ConfigProfile(
        profile_id="portable-mcpservers",
        revision="unversioned",
        status="documentation-reviewed",
        source_url="https://code.visualstudio.com/docs/agents/reference/mcp-configuration",
    ),
    "servers": ConfigProfile(
        profile_id="vscode-editor-managed",
        revision="0695d91131628a77143182333b5bf2a7a57245f4",
        status="source-pinned-runtime-schema",
        source_url=(
            "https://github.com/microsoft/vscode/blob/"
            "0695d91131628a77143182333b5bf2a7a57245f4/"
            "src/vs/workbench/contrib/mcp/common/mcpConfiguration.ts"
        ),
    ),
    "copilotBare": ConfigProfile(
        profile_id="copilot-cli-bare",
        revision="documentation-reviewed-2026-12-16",
        status="documentation-reviewed",
        source_url="https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference",
    ),
}


def get_config_profile(config_format: str) -> ConfigProfile:
    """Return profile metadata for a parser-recognized root format."""
    try:
        return _CONFIG_PROFILES[config_format]
    except KeyError as exc:
        raise ValueError(f"Unknown MCP configuration format: {config_format}") from exc


def list_config_profiles() -> tuple[tuple[str, ConfigProfile], ...]:
    """Return profiles in deterministic parser-format order."""
    return tuple(_CONFIG_PROFILES.items())
