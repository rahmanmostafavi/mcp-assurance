from pathlib import Path
from types import SimpleNamespace

import pytest

from mcp_assurance.inventory import (
    InventoryManifest,
    build_snapshot,
    diff_snapshots,
    load_manifest,
    load_snapshot,
)


def _manifest(**server_changes: object) -> InventoryManifest:
    payload = {
        "servers": [
            {
                "name": "demo",
                "transport": "stdio",
                "capabilities": {"tools": True, "resources": True},
                "tools": [
                    {
                        "name": "lookup",
                        "description": "Look up a record",
                        "input_schema": {
                            "type": "object",
                            "properties": {"query": {"type": "string"}},
                        },
                    }
                ],
                "resources": [{"name": "status", "mime_type": "text/plain"}],
                "prompts": [{"name": "summarize", "description": "Summarize data"}],
            }
        ]
    }
    payload["servers"][0].update(server_changes)
    return InventoryManifest.model_validate(payload)


def test_snapshot_is_deterministic_and_sorts_entries() -> None:
    first = build_snapshot(_manifest())
    second = build_snapshot(
        InventoryManifest.model_validate(
            {
                "servers": [
                    {
                        "name": "demo",
                        "transport": "stdio",
                        "capabilities": {"resources": True, "tools": True},
                        "tools": [
                            {
                                "name": "lookup",
                                "description": "Look up a record",
                                "input_schema": {
                                    "properties": {"query": {"type": "string"}},
                                    "type": "object",
                                },
                            }
                        ],
                        "resources": [{"name": "status", "mime_type": "text/plain"}],
                        "prompts": [{"name": "summarize", "description": "Summarize data"}],
                    }
                ]
            }
        )
    )
    assert first.model_dump_json() == second.model_dump_json()


def test_schema_values_are_hashed_not_retained() -> None:
    secret_like_default = "fixture-only-sensitive-value"
    manifest = _manifest(
        tools=[
            {
                "name": "lookup",
                "input_schema": {"default": secret_like_default},
            }
        ]
    )
    rendered = build_snapshot(manifest).model_dump_json()
    assert secret_like_default not in rendered
    assert "schema_digest" in rendered


def test_diff_detects_add_remove_and_metadata_change() -> None:
    before = build_snapshot(_manifest())
    after = build_snapshot(
        _manifest(
            tools=[
                {"name": "lookup", "description": "Updated description"},
                {"name": "create", "description": "Create a record"},
            ],
            resources=[],
            prompts=[{"name": "summarize", "description": "Updated prompt"}],
        )
    )
    result = diff_snapshots(before, after)
    assert [(item.category, item.name) for item in result.added] == [("tool", "create")]
    assert [(item.category, item.name) for item in result.removed] == [("resource", "status")]
    changed = {(item.category, item.name): item for item in result.changed}
    assert set(changed) == {("tool", "lookup"), ("prompt", "summarize")}
    assert changed[("tool", "lookup")].changed_fields == [
        "description",
        "input_schema",
    ]
    assert changed[("prompt", "summarize")].changed_fields == ["description"]
    assert result.has_drift


def test_diff_identifies_output_schema_change() -> None:
    before = build_snapshot(_manifest())
    after = build_snapshot(
        _manifest(
            tools=[
                {
                    "name": "lookup",
                    "description": "Look up a record",
                    "input_schema": {
                        "type": "object",
                        "properties": {"query": {"type": "string"}},
                    },
                    "output_schema": {
                        "type": "object",
                        "properties": {"id": {"type": "string"}},
                    },
                }
            ]
        )
    )
    result = diff_snapshots(before, after)
    assert len(result.changed) == 1
    assert result.changed[0].changed_fields == ["output_schema"]


def test_diff_detects_server_transport_change() -> None:
    before = build_snapshot(_manifest())
    after = build_snapshot(_manifest(transport="http"))
    result = diff_snapshots(before, after)
    assert len(result.changed) == 1
    assert result.changed[0].category == "server"
    assert result.changed[0].changed_fields == ["transport"]


def test_duplicate_server_and_entity_names_are_rejected() -> None:
    duplicate_servers = InventoryManifest.model_validate(
        {"servers": [{"name": "demo"}, {"name": "demo"}]}
    )
    with pytest.raises(ValueError, match="duplicate server"):
        build_snapshot(duplicate_servers)

    with pytest.raises(ValueError, match="duplicate tools"):
        build_snapshot(_manifest(tools=[{"name": "same"}, {"name": "same"}]))


def test_manifest_loader_rejects_non_finite_numbers(tmp_path: Path) -> None:
    path = tmp_path / "inventory.json"
    path.write_text('{"servers": [], "value": NaN}', encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid inventory manifest"):
        load_manifest(path)


@pytest.mark.parametrize(
    "content",
    [
        '{"schema_version": 1, "servers": [], "schema_version": 1}',
        '{"schema_version": 1, "servers": [{"name": "first", "name": "second"}]}',
        (
            '{"schema_version": 1, "servers": [{"name": "demo", '
            '"tools": [{"name": "first", "name": "second"}]}]}'
        ),
        (
            '{"schema_version": 1, "servers": [{"name": "demo", '
            '"tools": [{"name": "x", "input_schema": '
            '{"type": "object", "type": "string"}}]}]}'
        ),
    ],
)
def test_manifest_loader_rejects_duplicate_json_keys(tmp_path: Path, content: str) -> None:
    path = tmp_path / "duplicate-manifest.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate JSON object key"):
        load_manifest(path)


def test_snapshot_loader_rejects_duplicate_json_keys(tmp_path: Path) -> None:
    path = tmp_path / "duplicate-snapshot.json"
    path.write_text(
        '{"schema_version": 1, "fingerprint_algorithm": "sha256", '
        '"servers": [], "schema_version": 1}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate JSON object key"):
        load_snapshot(path)


def test_manifest_loader_enforces_size_limit(tmp_path: Path) -> None:
    path = tmp_path / "large.json"
    path.write_text(" " * 2_097_153, encoding="utf-8")
    with pytest.raises(ValueError, match="size limit"):
        load_manifest(path)


@pytest.mark.parametrize(
    ("loader", "payload"),
    [
        (load_manifest, '{"schema_version": 1, "servers": []}'),
        (
            load_snapshot,
            '{"schema_version": 1, "fingerprint_algorithm": "sha256", "servers": []}',
        ),
    ],
)
def test_inventory_loaders_enforce_limit_when_file_grows_after_stat(
    tmp_path: Path,
    monkeypatch,
    loader,
    payload: str,
) -> None:
    path = tmp_path / "grown.json"
    path.write_text((" " * 2_097_152) + payload, encoding="utf-8")
    monkeypatch.setattr(
        Path,
        "stat",
        lambda self, *args, **kwargs: SimpleNamespace(st_size=1),
    )
    with pytest.raises(ValueError, match="size limit"):
        loader(path)


@pytest.mark.parametrize("loader", [load_manifest, load_snapshot])
def test_inventory_loaders_reject_excessive_json_nesting(
    tmp_path: Path,
    loader,
) -> None:
    path = tmp_path / "deeply-nested.json"
    content = (
        '{"schema_version": 1, "servers": [], "nested": '
        + ("[" * 1200)
        + "0"
        + ("]" * 1200)
        + "}"
    )
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid inventory"):
        loader(path)
