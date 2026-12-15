from pathlib import Path

import pytest

from mcp_assurance.discovery import discover_config_paths


@pytest.mark.parametrize(
    ("platform", "relative"),
    [
        ("win32", Path("Claude/claude_desktop_config.json")),
        ("darwin", Path("Library/Application Support/Claude/claude_desktop_config.json")),
        ("linux", Path(".config/Claude/claude_desktop_config.json")),
    ],
)
def test_discovers_claude_desktop_path(tmp_path: Path, platform: str, relative: Path) -> None:
    if platform == "win32":
        root = tmp_path / "roaming"
        env = {"APPDATA": str(root)}
    else:
        root = tmp_path
        env = {}
    target = root / relative
    target.parent.mkdir(parents=True)
    target.write_text('{"mcpServers": {}}', encoding="utf-8")

    found = discover_config_paths(tmp_path, platform=platform, environ=env)

    assert ("Claude Desktop", target.resolve()) in found


def test_linux_respects_xdg_config_home(tmp_path: Path) -> None:
    custom = tmp_path / "custom-config"
    target = custom / "Claude" / "claude_desktop_config.json"
    target.parent.mkdir(parents=True)
    target.write_text("{}", encoding="utf-8")

    found = discover_config_paths(
        tmp_path,
        platform="linux",
        environ={"XDG_CONFIG_HOME": str(custom)},
    )

    assert ("Claude Desktop", target.resolve()) in found


def test_discovers_copilot_override_and_workspace_files(tmp_path: Path) -> None:
    copilot = tmp_path / "copilot-home"
    workspace = tmp_path / "project"
    targets = [
        copilot / "mcp-config.json",
        workspace / ".mcp.json",
        workspace / ".github" / "mcp.json",
        workspace / ".cursor" / "mcp.json",
        workspace / ".vscode" / "mcp.json",
    ]
    for target in targets:
        target.parent.mkdir(parents=True)
        target.write_text("{}", encoding="utf-8")

    found = discover_config_paths(
        tmp_path,
        platform="linux",
        environ={"COPILOT_HOME": str(copilot)},
        workspace=workspace,
    )

    assert {path for _, path in found} == {path.resolve() for path in targets}


def test_does_not_follow_symlinked_candidate(tmp_path: Path) -> None:
    home = tmp_path / "home"
    outside = tmp_path / "outside.json"
    candidate = home / ".cursor" / "mcp.json"
    candidate.parent.mkdir(parents=True)
    outside.write_text("{}", encoding="utf-8")
    try:
        candidate.symlink_to(outside)
    except OSError:
        pytest.skip("Symlinks are unavailable on this platform")

    found = discover_config_paths(home, platform="linux", environ={})

    assert all(path != outside.resolve() for _, path in found)


def test_missing_files_are_not_reported(tmp_path: Path) -> None:
    assert discover_config_paths(tmp_path, platform="linux", environ={}) == []


def test_unknown_platform_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Unsupported platform"):
        discover_config_paths(tmp_path, platform="plan9", environ={})


def test_does_not_follow_symlinked_parent_outside_boundary(tmp_path: Path) -> None:
    home = tmp_path / "home"
    outside = tmp_path / "outside"
    outside.mkdir()
    target = outside / "mcp.json"
    target.write_text("{}", encoding="utf-8")
    home.mkdir()
    try:
        (home / ".cursor").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("Directory symlinks are unavailable on this platform")

    found = discover_config_paths(home, platform="linux", environ={})

    assert all(path != target.resolve() for _, path in found)


def test_discovers_native_vscode_workspace_config(tmp_path: Path) -> None:
    workspace = tmp_path / "project"
    target = workspace / ".mcp.json"
    target.parent.mkdir(parents=True)
    target.write_text(
        '{"mcpServers": {"demo": {"type": "http", "url": "https://example.test/mcp"}}}',
        encoding="utf-8",
    )

    found = discover_config_paths(
        tmp_path,
        platform="linux",
        environ={},
        workspace=workspace,
    )

    assert ("VS Code / Copilot (workspace)", target.resolve()) in found


@pytest.mark.parametrize(
    ("platform", "relative", "environment"),
    [
        (
            "linux",
            Path(".config/devin/mcp_config.json"),
            {},
        ),
        (
            "darwin",
            Path(".config/devin/mcp_config.json"),
            {},
        ),
        (
            "win32",
            Path("devin/mcp_config.json"),
            {"APPDATA": "APPDATA_ROOT"},
        ),
    ],
)
def test_discovers_current_windsurf_devin_user_config(
    tmp_path: Path,
    platform: str,
    relative: Path,
    environment: dict[str, str],
) -> None:
    if platform == "win32":
        root = tmp_path / "roaming"
        env = {"APPDATA": str(root)}
    else:
        root = tmp_path
        env = environment
    target = root / relative
    target.parent.mkdir(parents=True)
    target.write_text(
        '{"mcpServers": {"remote": {"url": "https://example.test/mcp"}}}',
        encoding="utf-8",
    )

    found = discover_config_paths(tmp_path, platform=platform, environ=env)

    assert ("Windsurf / Devin Local", target.resolve()) in found


def test_discovers_devin_workspace_and_local_override(tmp_path: Path) -> None:
    workspace = tmp_path / "project"
    shared = workspace / ".devin" / "mcp_config.json"
    private = workspace / ".devin" / "mcp_config.local.json"
    shared.parent.mkdir(parents=True)
    shared.write_text('{"mcpServers": {}}', encoding="utf-8")
    private.write_text('{"mcpServers": {}}', encoding="utf-8")

    found = discover_config_paths(
        tmp_path,
        platform="linux",
        environ={},
        workspace=workspace,
    )

    assert ("Windsurf / Devin Local (workspace)", shared.resolve()) in found
    assert ("Windsurf / Devin Local (private workspace)", private.resolve()) in found
