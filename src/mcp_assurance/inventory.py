"""Deterministic, fixture-driven MCP inventory snapshots and drift detection."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

MAX_INVENTORY_BYTES = 2_097_152
ENTRY_CATEGORIES: dict[str, Literal["tool", "resource", "prompt"]] = {
    "tools": "tool",
    "resources": "resource",
    "prompts": "prompt",
}


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate keys at every level of an untrusted JSON document."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key: {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    """Reject NaN and Infinity, which are not valid JSON numbers."""
    raise ValueError(f"Invalid JSON numeric constant: {value}")


class InventoryModel(BaseModel):
    """Base model for strict inventory contracts."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ToolManifest(InventoryModel):
    """Tool metadata supplied by a trusted inventory fixture."""

    name: str = Field(min_length=1, max_length=256)
    description: str = Field(default="", max_length=4000)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] = Field(default_factory=dict)


class ResourceManifest(InventoryModel):
    """Resource metadata; resource contents are intentionally excluded."""

    name: str = Field(min_length=1, max_length=512)
    description: str = Field(default="", max_length=4000)
    mime_type: str = Field(default="", max_length=256)


class PromptManifest(InventoryModel):
    """Prompt metadata; prompt contents are intentionally excluded."""

    name: str = Field(min_length=1, max_length=256)
    description: str = Field(default="", max_length=4000)


class ServerManifest(InventoryModel):
    """One server's declared inventory metadata."""

    name: str = Field(min_length=1, max_length=256)
    transport: str = Field(default="unknown", max_length=64)
    capabilities: dict[str, bool] = Field(default_factory=dict)
    tools: list[ToolManifest] = Field(default_factory=list)
    resources: list[ResourceManifest] = Field(default_factory=list)
    prompts: list[PromptManifest] = Field(default_factory=list)


class InventoryManifest(InventoryModel):
    """Input contract for offline inventory fixtures."""

    schema_version: Literal[1] = 1
    servers: list[ServerManifest] = Field(default_factory=list)


class InventoryEntry(InventoryModel):
    """Normalized metadata for one tool, resource, or prompt."""

    name: str
    description: str = ""
    attributes: dict[str, str] = Field(default_factory=dict)
    schema_digest: str | None = None
    schema_components: dict[str, str] = Field(default_factory=dict)


class ServerInventory(InventoryModel):
    """Normalized inventory for one configured MCP server."""

    name: str
    transport: str
    capabilities: dict[str, bool]
    tools: list[InventoryEntry]
    resources: list[InventoryEntry]
    prompts: list[InventoryEntry]
    fingerprint: str


class InventorySnapshot(InventoryModel):
    """Stable, timestamp-free inventory snapshot."""

    schema_version: Literal[1] = 1
    fingerprint_algorithm: Literal["sha256"] = "sha256"
    servers: list[ServerInventory]


class DriftChange(InventoryModel):
    """One explainable inventory addition, removal, or modification."""

    category: Literal["server", "tool", "resource", "prompt"]
    server: str
    name: str
    change: Literal["added", "removed", "changed"]
    before_digest: str | None = None
    after_digest: str | None = None
    changed_fields: list[str] = Field(default_factory=list)


class InventoryDiff(InventoryModel):
    """Deterministic comparison between two inventory snapshots."""

    schema_version: Literal[1] = 1
    added: list[DriftChange] = Field(default_factory=list)
    removed: list[DriftChange] = Field(default_factory=list)
    changed: list[DriftChange] = Field(default_factory=list)

    @property
    def has_drift(self) -> bool:
        """Return whether any inventory difference was detected."""
        return bool(self.added or self.removed or self.changed)


def _canonical_json(value: Any) -> str:
    """Serialize JSON-compatible data with stable ordering and strict numbers."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _digest(value: Any) -> str:
    """Return a SHA-256 digest of canonical JSON data."""
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def build_snapshot(manifest: InventoryManifest) -> InventorySnapshot:
    """Build a stable snapshot without retaining raw schemas or runtime values."""
    server_names = [server.name for server in manifest.servers]
    if len(server_names) != len(set(server_names)):
        raise ValueError("Inventory contains duplicate server names.")

    normalized_servers: list[ServerInventory] = []
    for server in sorted(manifest.servers, key=lambda item: item.name):
        collections = {
            "tools": [item.name for item in server.tools],
            "resources": [item.name for item in server.resources],
            "prompts": [item.name for item in server.prompts],
        }
        for category, names in collections.items():
            if len(names) != len(set(names)):
                raise ValueError(f"Server '{server.name}' contains duplicate {category}.")

        tools = [
            InventoryEntry(
                name=item.name,
                description=item.description,
                schema_digest=_digest({"input": item.input_schema, "output": item.output_schema}),
                schema_components={
                    "input_schema": _digest(item.input_schema),
                    "output_schema": _digest(item.output_schema),
                },
            )
            for item in sorted(server.tools, key=lambda entry: entry.name)
        ]
        resources = [
            InventoryEntry(
                name=item.name,
                description=item.description,
                attributes={"mime_type": item.mime_type},
            )
            for item in sorted(server.resources, key=lambda entry: entry.name)
        ]
        prompts = [
            InventoryEntry(name=item.name, description=item.description)
            for item in sorted(server.prompts, key=lambda entry: entry.name)
        ]
        server_identity = {
            "name": server.name,
            "transport": server.transport,
            "capabilities": server.capabilities,
        }
        normalized_servers.append(
            ServerInventory(
                name=server.name,
                transport=server.transport,
                capabilities=dict(sorted(server.capabilities.items())),
                tools=tools,
                resources=resources,
                prompts=prompts,
                fingerprint=_digest(server_identity),
            )
        )

    return InventorySnapshot(servers=normalized_servers)


def _read_bounded_utf8(path: Path, label: str) -> str:
    """Read at most the configured limit plus one byte from an untrusted file."""
    with path.open("rb") as stream:
        content = stream.read(MAX_INVENTORY_BYTES + 1)
    if len(content) > MAX_INVENTORY_BYTES:
        raise ValueError(f"{label} exceeds the size limit.")
    return content.decode("utf-8")


def load_manifest(path: Path) -> InventoryManifest:
    """Load bounded JSON, rejecting duplicate keys and non-standard numbers."""
    try:
        content = _read_bounded_utf8(path, "Inventory manifest")
        payload = json.loads(
            content,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_constant,
        )
        return InventoryManifest.model_validate(payload)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ValueError(f"Invalid inventory manifest: {exc}") from exc


def load_snapshot(path: Path) -> InventorySnapshot:
    """Load a bounded snapshot, rejecting duplicate keys and non-standard numbers."""
    try:
        content = _read_bounded_utf8(path, "Inventory snapshot")
        payload = json.loads(
            content,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_constant,
        )
        return InventorySnapshot.model_validate(payload)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ValueError(f"Invalid inventory snapshot: {exc}") from exc


def _entry_digest(entry: InventoryEntry) -> str:
    """Return a stable digest for one normalized entry."""
    return _digest(entry.model_dump(mode="json", exclude_none=True))


def diff_snapshots(before: InventorySnapshot, after: InventorySnapshot) -> InventoryDiff:
    """Compare snapshots and report only meaningful, named metadata changes."""
    before_servers = {server.name: server for server in before.servers}
    after_servers = {server.name: server for server in after.servers}
    added: list[DriftChange] = []
    removed: list[DriftChange] = []
    changed: list[DriftChange] = []

    for name in sorted(after_servers.keys() - before_servers.keys()):
        server = after_servers[name]
        added.append(
            DriftChange(
                category="server",
                server=name,
                name=name,
                change="added",
                after_digest=server.fingerprint,
            )
        )
    for name in sorted(before_servers.keys() - after_servers.keys()):
        server = before_servers[name]
        removed.append(
            DriftChange(
                category="server",
                server=name,
                name=name,
                change="removed",
                before_digest=server.fingerprint,
            )
        )

    for server_name in sorted(before_servers.keys() & after_servers.keys()):
        old_server = before_servers[server_name]
        new_server = after_servers[server_name]
        if old_server.fingerprint != new_server.fingerprint:
            server_changed_fields = [
                field
                for field in ("transport", "capabilities")
                if getattr(old_server, field) != getattr(new_server, field)
            ]
            changed.append(
                DriftChange(
                    category="server",
                    server=server_name,
                    name=server_name,
                    change="changed",
                    before_digest=old_server.fingerprint,
                    after_digest=new_server.fingerprint,
                    changed_fields=server_changed_fields,
                )
            )
        for category in ("tools", "resources", "prompts"):
            old_entries = {item.name: item for item in getattr(old_server, category)}
            new_entries = {item.name: item for item in getattr(new_server, category)}
            for name in sorted(new_entries.keys() - old_entries.keys()):
                added.append(
                    DriftChange(
                        category=ENTRY_CATEGORIES[category],
                        server=server_name,
                        name=name,
                        change="added",
                        after_digest=_entry_digest(new_entries[name]),
                    )
                )
            for name in sorted(old_entries.keys() - new_entries.keys()):
                removed.append(
                    DriftChange(
                        category=ENTRY_CATEGORIES[category],
                        server=server_name,
                        name=name,
                        change="removed",
                        before_digest=_entry_digest(old_entries[name]),
                    )
                )
            for name in sorted(old_entries.keys() & new_entries.keys()):
                old_digest = _entry_digest(old_entries[name])
                new_digest = _entry_digest(new_entries[name])
                if old_digest != new_digest:
                    old_entry = old_entries[name]
                    new_entry = new_entries[name]
                    changed_fields: list[str] = []
                    if old_entry.description != new_entry.description:
                        changed_fields.append("description")
                    old_attributes = old_entry.attributes
                    new_attributes = new_entry.attributes
                    for attribute_name in sorted(set(old_attributes) | set(new_attributes)):
                        if old_attributes.get(attribute_name) != new_attributes.get(attribute_name):
                            changed_fields.append(f"attributes.{attribute_name}")
                    if old_entry.schema_components or new_entry.schema_components:
                        for schema_name in ("input_schema", "output_schema"):
                            old_schema_digest = old_entry.schema_components.get(schema_name)
                            new_schema_digest = new_entry.schema_components.get(schema_name)
                            if old_schema_digest != new_schema_digest:
                                changed_fields.append(schema_name)
                    elif old_entry.schema_digest != new_entry.schema_digest:
                        changed_fields.append("schema")
                    changed.append(
                        DriftChange(
                            category=ENTRY_CATEGORIES[category],
                            server=server_name,
                            name=name,
                            change="changed",
                            before_digest=old_digest,
                            after_digest=new_digest,
                            changed_fields=changed_fields,
                        )
                    )

    def sort_key(item: DriftChange) -> tuple[str, str, str]:
        return (item.server, item.category, item.name)

    return InventoryDiff(
        added=sorted(added, key=sort_key),
        removed=sorted(removed, key=sort_key),
        changed=sorted(changed, key=sort_key),
    )
