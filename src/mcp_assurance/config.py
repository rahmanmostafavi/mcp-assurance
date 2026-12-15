"""Safe, bounded parsing for supported MCP JSON configuration formats."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

MAX_CONFIG_BYTES = 1_048_576


class ConfigDocument(BaseModel):
    """Normalized MCP configuration document."""

    model_config = ConfigDict(extra="forbid")
    source: str = Field(min_length=1)
    format: str
    servers: dict[str, dict[str, Any]]


class ConfigParseError(ValueError):
    """Raised when a configuration is invalid or unsupported."""


def parse_config_text(content: str, source: str = "<memory>") -> ConfigDocument:
    """Parse JSON without resolving variables, reading secrets, or executing commands."""
    try:
        payload = json.loads(content)
    except json.JSONDecodeError as exc:
        message = f"Invalid JSON at line {exc.lineno}, column {exc.colno}."
        raise ConfigParseError(message) from exc

    if not isinstance(payload, dict):
        raise ConfigParseError("Configuration root must be a JSON object.")

    has_portable = "mcpServers" in payload
    has_editor = "servers" in payload
    if has_portable and has_editor:
        raise ConfigParseError("Ambiguous configuration: both 'mcpServers' and 'servers' exist.")
    if not has_portable and not has_editor:
        raise ConfigParseError("Unsupported configuration: expected 'mcpServers' or 'servers'.")

    key = "mcpServers" if has_portable else "servers"
    raw_servers = payload[key]
    if not isinstance(raw_servers, dict):
        raise ConfigParseError(f"'{key}' must be a JSON object.")

    servers: dict[str, dict[str, Any]] = {}
    for name, value in raw_servers.items():
        if not isinstance(name, str) or not isinstance(value, dict):
            raise ConfigParseError("Each server must have a string name and an object definition.")
        servers[name] = value

    return ConfigDocument(
        source=source,
        format="mcpServers" if has_portable else "servers",
        servers=servers,
    )


def load_config(path: Path) -> ConfigDocument:
    """Read one explicitly selected configuration file within a strict size limit."""
    try:
        size = path.stat().st_size
    except OSError as exc:
        detail = exc.strerror or "I/O error"
        raise ConfigParseError(
            f"Cannot access configuration file: {detail}."
        ) from exc

    if size > MAX_CONFIG_BYTES:
        raise ConfigParseError(f"Configuration exceeds the {MAX_CONFIG_BYTES}-byte size limit.")

    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ConfigParseError(
            "Configuration must be a readable UTF-8 text file."
        ) from exc

    return parse_config_text(content, str(path))
