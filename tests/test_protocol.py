from pathlib import Path

import pytest

from mcp_assurance.protocol import (
    MAX_TRANSCRIPT_BYTES,
    ProtocolTranscript,
    TranscriptParseError,
    load_transcript,
    validate_transcript,
)


def test_valid_initialize_and_tools_list_transcript() -> None:
    fixture = Path("tests/fixtures/protocol-valid.json")
    result = validate_transcript(load_transcript(fixture))

    assert result.valid
    assert result.messages_checked == 5
    assert result.issues == ()


def test_transcript_without_initialize_is_rejected() -> None:
    fixture = Path("tests/fixtures/protocol-invalid-lifecycle.json")
    result = validate_transcript(load_transcript(fixture))

    assert not result.valid
    assert any(issue.code == "MCP-LIFECYCLE-001" for issue in result.issues)


def test_unmatched_response_is_reported() -> None:
    transcript = ProtocolTranscript.model_validate(
        {
            "schema_version": 1,
            "messages": [
                {
                    "direction": "client",
                    "message": {"jsonrpc": "2.0", "id": 9, "method": "initialize"},
                },
                {
                    "direction": "server",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 99,
                        "result": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": {},
                            "serverInfo": {"name": "demo", "version": "1"},
                        },
                    },
                },
            ],
        }
    )

    result = validate_transcript(transcript)

    assert not result.valid
    assert any(issue.code == "JSONRPC-010" for issue in result.issues)


def test_duplicate_json_property_is_rejected(tmp_path) -> None:
    path = tmp_path / "duplicate.json"
    path.write_text(
        '{"schema_version": 1, "schema_version": 1, "messages": []}',
        encoding="utf-8",
    )

    with pytest.raises(TranscriptParseError, match="duplicate"):
        load_transcript(path)


def test_transcript_size_limit_is_enforced(tmp_path) -> None:
    path = tmp_path / "large.json"
    path.write_text(" " * (MAX_TRANSCRIPT_BYTES + 1), encoding="utf-8")

    with pytest.raises(TranscriptParseError, match="size limit"):
        load_transcript(path)


def test_transcript_file_read_is_bounded(tmp_path, monkeypatch) -> None:
    path = tmp_path / "growing.json"
    path.write_text("{}", encoding="utf-8")
    requested_sizes: list[int] = []

    class BoundedReader:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, size: int = -1) -> bytes:
            requested_sizes.append(size)
            return b"x" * (size + 1)

    monkeypatch.setattr(Path, "open", lambda self, mode="r": BoundedReader())

    with pytest.raises(TranscriptParseError, match="size limit"):
        load_transcript(path)

    assert requested_sizes == [MAX_TRANSCRIPT_BYTES + 1]


def test_tools_list_before_initialized_notification_is_rejected() -> None:
    transcript = ProtocolTranscript.model_validate(
        {
            "schema_version": 1,
            "messages": [
                {
                    "direction": "client",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                    },
                },
                {
                    "direction": "server",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "demo", "version": "1"},
                        },
                    },
                },
                {
                    "direction": "client",
                    "message": {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                },
                {
                    "direction": "server",
                    "message": {"jsonrpc": "2.0", "id": 2, "result": {"tools": []}},
                },
                {
                    "direction": "client",
                    "message": {"jsonrpc": "2.0", "method": "notifications/initialized"},
                },
            ],
        }
    )

    result = validate_transcript(transcript)

    assert not result.valid
    assert any(issue.code == "MCP-LIFECYCLE-001" for issue in result.issues)


def test_large_integer_request_ids_do_not_overflow() -> None:
    transcript = ProtocolTranscript.model_validate(
        {
            "schema_version": 1,
            "messages": [
                {
                    "direction": "client",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 10**400,
                        "method": "initialize",
                    },
                }
            ],
        }
    )

    result = validate_transcript(transcript)

    assert not result.valid
    assert any(issue.code == "JSONRPC-011" for issue in result.issues)


def test_valid_stateless_2026_transcript() -> None:
    fixture = Path("tests/fixtures/protocol-stateless-valid.json")
    result = validate_transcript(load_transcript(fixture))

    assert result.valid
    assert result.messages_checked == 4
    assert result.issues == ()


def test_stateless_request_requires_metadata_and_result_type() -> None:
    transcript = ProtocolTranscript.model_validate(
        {
            "schema_version": 1,
            "messages": [
                {
                    "direction": "client",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/list",
                        "params": {
                            "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
                        },
                    },
                },
                {
                    "direction": "server",
                    "message": {"jsonrpc": "2.0", "id": 1, "result": {"tools": []}},
                },
            ],
        }
    )

    result = validate_transcript(transcript)

    assert not result.valid
    codes = {issue.code for issue in result.issues}
    assert "MCP-STATELESS-005" in codes
    assert "MCP-STATELESS-007" in codes
    assert "MCP-TOOLS-003" in codes
    assert "MCP-TOOLS-004" in codes


def test_stateless_server_discover_requires_version_capabilities_and_cache_hints() -> None:
    transcript = ProtocolTranscript.model_validate(
        {
            "schema_version": 1,
            "messages": [
                {
                    "direction": "client",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "server/discover",
                        "params": {
                            "_meta": {
                                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                                "io.modelcontextprotocol/clientCapabilities": {},
                            }
                        },
                    },
                },
                {
                    "direction": "server",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {"resultType": "complete", "capabilities": {}},
                    },
                },
            ],
        }
    )

    result = validate_transcript(transcript)

    assert not result.valid
    codes = {issue.code for issue in result.issues}
    assert {"MCP-DISCOVER-002", "MCP-DISCOVER-004", "MCP-DISCOVER-005"} <= codes


def test_stateless_lifecycle_rejects_initialized_notification() -> None:
    transcript = ProtocolTranscript.model_validate(
        {
            "schema_version": 1,
            "messages": [
                {
                    "direction": "client",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/list",
                        "params": {
                            "_meta": {
                                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                                "io.modelcontextprotocol/clientCapabilities": {},
                            }
                        },
                    },
                },
                {
                    "direction": "server",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "resultType": "complete",
                            "ttlMs": 0,
                            "cacheScope": "private",
                            "tools": [],
                        },
                    },
                },
                {
                    "direction": "client",
                    "message": {
                        "jsonrpc": "2.0",
                        "method": "notifications/initialized",
                    },
                },
            ],
        }
    )

    result = validate_transcript(transcript)

    assert not result.valid
    assert any(issue.code == "MCP-STATELESS-001" for issue in result.issues)


def test_reused_request_id_is_matched_to_the_latest_outstanding_request() -> None:
    transcript = ProtocolTranscript.model_validate(
        {
            "schema_version": 1,
            "messages": [
                {
                    "direction": "client",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "server/discover",
                        "params": {
                            "_meta": {
                                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                                "io.modelcontextprotocol/clientCapabilities": {},
                            }
                        },
                    },
                },
                {
                    "direction": "server",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "resultType": "complete",
                            "supportedVersions": ["2026-07-28"],
                            "capabilities": {"tools": {}},
                            "ttlMs": 0,
                            "cacheScope": "private",
                        },
                    },
                },
                {
                    "direction": "client",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/list",
                        "params": {
                            "_meta": {
                                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                                "io.modelcontextprotocol/clientCapabilities": {},
                            }
                        },
                    },
                },
                {
                    "direction": "server",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {"resultType": "complete", "tools": []},
                    },
                },
            ],
        }
    )

    result = validate_transcript(transcript)

    assert not result.valid
    codes = {issue.code for issue in result.issues}
    assert "MCP-TOOLS-003" in codes
    assert "MCP-TOOLS-004" in codes


@pytest.mark.parametrize(
    ("tools", "expected_code"),
    [
        (
            [
                {"name": "lookup", "inputSchema": {"type": "object"}},
                {"name": "lookup", "inputSchema": {"type": "object"}},
            ],
            "MCP-TOOLS-005",
        ),
        ([{"name": " ", "inputSchema": {"type": "object"}}], "MCP-TOOLS-002"),
        (
            [
                {
                    "name": "lookup",
                    "inputSchema": {"type": "object"},
                    "annotations": [],
                }
            ],
            "MCP-TOOLS-006",
        ),
        (
            [
                {
                    "name": "lookup",
                    "inputSchema": {"type": "object"},
                    "outputSchema": [],
                }
            ],
            "MCP-TOOLS-006",
        ),
        (
            [
                {
                    "name": "lookup",
                    "inputSchema": {"type": "object"},
                    "description": 42,
                }
            ],
            "MCP-TOOLS-006",
        ),
    ],
)
def test_tools_list_rejects_duplicate_or_malformed_descriptors(
    tools: list[dict[str, object]],
    expected_code: str,
) -> None:
    transcript = ProtocolTranscript.model_validate(
        {
            "schema_version": 1,
            "messages": [
                {
                    "direction": "client",
                    "message": {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                },
                {
                    "direction": "server",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "demo", "version": "1"},
                        },
                    },
                },
                {
                    "direction": "client",
                    "message": {
                        "jsonrpc": "2.0",
                        "method": "notifications/initialized",
                    },
                },
                {
                    "direction": "client",
                    "message": {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                },
                {
                    "direction": "server",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "result": {"tools": tools},
                    },
                },
            ],
        }
    )

    result = validate_transcript(transcript)

    assert not result.valid
    assert expected_code in {issue.code for issue in result.issues}


def test_tools_list_accepts_valid_optional_descriptor_metadata() -> None:
    transcript = ProtocolTranscript.model_validate(
        {
            "schema_version": 1,
            "messages": [
                {
                    "direction": "client",
                    "message": {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                },
                {
                    "direction": "server",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "demo", "version": "1"},
                        },
                    },
                },
                {
                    "direction": "client",
                    "message": {
                        "jsonrpc": "2.0",
                        "method": "notifications/initialized",
                    },
                },
                {
                    "direction": "client",
                    "message": {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                },
                {
                    "direction": "server",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "result": {
                            "tools": [
                                {
                                    "name": "lookup",
                                    "description": "Find a record.",
                                    "inputSchema": {"type": "object", "properties": {}},
                                    "outputSchema": {"type": "object"},
                                    "annotations": {"readOnlyHint": True},
                                }
                            ]
                        },
                    },
                },
            ],
        }
    )

    result = validate_transcript(transcript)

    assert result.valid
    assert result.issues == ()
