from pathlib import Path

import pytest

from mcp_assurance.protocol import (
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
    assert any(issue.code == "MCP-INIT-001" for issue in result.issues)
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
    path.write_text(" " * 2_097_153, encoding="utf-8")

    with pytest.raises(TranscriptParseError, match="size limit"):
        load_transcript(path)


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
