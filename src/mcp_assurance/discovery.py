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
    candidates: list[tuple[str, Path, Path]] = []

    if platform == "win32":
        appdata = env.get("APPDATA")
        if appdata:
            claude_path = Path(appdata) / "Claude" / "claude_desktop_config.json"
            candidates.append(("Claude Desktop", claude_path, Path(appdata)))
        candidates.append(("Cursor (global)", home / ".cursor" / "mcp.json", home))
        candidates.append(
            (
                "Windsurf (legacy)",
                home / ".codeium" / "windsurf" / "mcp_config.json",
                home,
            )
        )
        devin_home = env.get("APPDATA")
        if devin_home:
            candidates.append(
                (
                    "Windsurf / Devin Local",
                    Path(devin_home) / "devin" / "mcp_config.json",
                    Path(devin_home),
                )
            )
    elif platform == "darwin":
        claude_path = home.joinpath(
            "Library",
            "Application Support",
            "Claude",
            "claude_desktop_config.json",
        )
        candidates.extend(
            [
                ("Claude Desktop", claude_path, home),
                ("Cursor (global)", home / ".cursor" / "mcp.json", home),
                (
                    "Windsurf (legacy)",
                    home / ".codeium" / "windsurf" / "mcp_config.json",
                    home,
                ),
                (
                    "Windsurf / Devin Local",
                    home / ".config" / "devin" / "mcp_config.json",
                    home / ".config",
                ),
            ]
        )
    elif platform.startswith("linux"):
        xdg_config = Path(env.get("XDG_CONFIG_HOME", str(home / ".config")))
        candidates.extend(
            [
                (
                    "Claude Desktop",
                    xdg_config / "Claude" / "claude_desktop_config.json",
                    xdg_config,
                ),
                ("Cursor (global)", home / ".cursor" / "mcp.json", home),
                ("Windsurf (legacy)", home / ".codeium" / "windsurf" / "mcp_config.json", home),
                (
                    "Windsurf / Devin Local",
                    home / ".config" / "devin" / "mcp_config.json",
                    home / ".config",
                ),
            ]
        )
    else:
        raise ValueError(f"Unsupported platform: {platform}")

    copilot_home = env.get("COPILOT_HOME")
    copilot_dir = Path(copilot_home) if copilot_home else home / ".copilot"
    candidates.append(("GitHub Copilot CLI", copilot_dir / "mcp-config.json", copilot_dir))

    if workspace is not None:
        candidates.extend(
            [
                ("VS Code / Copilot (workspace)", workspace / ".mcp.json", workspace),
                (
                    "GitHub Copilot CLI (workspace)",
                    workspace / ".github" / "mcp.json",
                    workspace,
                ),
                ("Cursor (workspace)", workspace / ".cursor" / "mcp.json", workspace),
                (
                    "VS Code Local (legacy workspace)",
                    workspace / ".vscode" / "mcp.json",
                    workspace,
                ),
                (
                    "Windsurf / Devin Local (workspace)",
                    workspace / ".devin" / "mcp_config.json",
                    workspace,
                ),
                (
                    "Windsurf / Devin Local (private workspace)",
                    workspace / ".devin" / "mcp_config.local.json",
                    workspace,
                ),
            ]
        )

    discovered: list[tuple[str, Path]] = []
    seen: set[Path] = set()
    for client, candidate, boundary in candidates:
        try:
            if candidate.is_symlink() or not candidate.is_file():
                continue
            resolved_boundary = boundary.resolve(strict=True)
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(resolved_boundary)
        except (OSError, ValueError):
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        discovered.append((client, resolved))
    return discovered
