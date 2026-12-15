"""Safe discovery of documented MCP client configuration locations."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path


def discover_config_paths(
    home: Path,
    *,
    platform: str,
    environ: Mapping[str, str] | None = None,
    workspace: Path | None = None,
) -> list[tuple[str, Path]]:
    """Return existing, documented candidate files without recursive searching."""
    env = os.environ if environ is None else environ
    candidates: list[tuple[str, Path]] = []

    if platform == "win32":
        appdata = env.get("APPDATA")
        if appdata:
            claude_path = Path(appdata) / "Claude" / "claude_desktop_config.json"
            candidates.append(("Claude Desktop", claude_path))
        candidates.append(("Cursor (global)", home / ".cursor" / "mcp.json"))
        candidates.append(
            ("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json")
        )
    elif platform == "darwin":
        claude_path = (
            home
            / "Library"
            / "Application Support"
            / "Claude"
            / "claude_desktop_config.json"
        )
        candidates.extend(
            [
                ("Claude Desktop", claude_path),
                ("Cursor (global)", home / ".cursor" / "mcp.json"),
                ("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"),
            ]
        )
    elif platform.startswith("linux"):
        xdg_config = Path(env.get("XDG_CONFIG_HOME", str(home / ".config")))
        candidates.extend(
            [
                ("Claude Desktop", xdg_config / "Claude" / "claude_desktop_config.json"),
                ("Cursor (global)", home / ".cursor" / "mcp.json"),
                ("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"),
            ]
        )
    else:
        raise ValueError(f"Unsupported platform: {platform}")

    copilot_home = env.get("COPILOT_HOME")
    copilot_dir = Path(copilot_home) if copilot_home else home / ".copilot"
    candidates.append(("GitHub Copilot CLI", copilot_dir / "mcp-config.json"))

    if workspace is not None:
        candidates.extend(
            [
                ("Cursor (workspace)", workspace / ".cursor" / "mcp.json"),
                ("VS Code (workspace)", workspace / ".vscode" / "mcp.json"),
            ]
        )

    discovered: list[tuple[str, Path]] = []
    seen: set[Path] = set()
    for client, candidate in candidates:
        try:
            if candidate.is_symlink() or not candidate.is_file():
                continue
            resolved = candidate.resolve(strict=True)
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        discovered.append((client, resolved))
    return discovered
