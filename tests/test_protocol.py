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


def _build_list_transcript(
    method: str,
    entries: list[dict[str, object]],
    *,
    stateless: bool = False,
    pages: list[tuple[object | None, object | None]] | None = None,
    cache_ttl: object = 0,
    cache_scope: object = "private",
) -> ProtocolTranscript:
    field = {
        "tools/list": "tools",
        "resources/list": "resources",
        "resources/templates/list": "resourceTemplates",
        "prompts/list": "prompts",
    }[method]
    messages: list[dict[str, object]] = []
    if not stateless:
        messages.extend(
            [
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
                            "capabilities": {},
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
            ]
        )

    request_pages = pages if pages is not None else [(None, None)]
    for page_index, (cursor, next_cursor) in enumerate(request_pages, start=2):
        params: dict[str, object] = {}
        if stateless:
            params["_meta"] = {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            }
        if cursor is not None:
            params["cursor"] = cursor
        request: dict[str, object] = {
            "jsonrpc": "2.0",
            "id": page_index,
            "method": method,
        }
        if params:
            request["params"] = params
        result: dict[str, object] = {field: entries}
        if stateless:
            result.update(
                {
                    "resultType": "complete",
                    "ttlMs": cache_ttl,
                    "cacheScope": cache_scope,
                }
            )
        if next_cursor is not None:
            result["nextCursor"] = next_cursor
        messages.extend(
            [
                {"direction": "client", "message": request},
                {
                    "direction": "server",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": page_index,
                        "result": result,
                    },
                },
            ]
        )
    return ProtocolTranscript.model_validate({"schema_version": 1, "messages": messages})


@pytest.mark.parametrize(
    ("method", "entries"),
    [
        (
            "resources/list",
            [
                {
                    "uri": "file:///workspace/README.md",
                    "name": "README",
                    "description": "Project overview",
                    "mimeType": "text/markdown",
                    "annotations": {"priority": 0.8},
                    "size": 128,
                }
            ],
        ),
        (
            "prompts/list",
            [
                {
                    "name": "review",
                    "title": "Code review",
                    "description": "Review source code",
                    "arguments": [{"name": "code", "description": "Source text", "required": True}],
                }
            ],
        ),
    ],
)
@pytest.mark.parametrize("stateless", [False, True])
def test_resource_and_prompt_list_accept_valid_descriptors(
    method: str,
    entries: list[dict[str, object]],
    stateless: bool,
) -> None:
    result = validate_transcript(_build_list_transcript(method, entries, stateless=stateless))

    assert result.valid
    assert result.issues == ()


@pytest.mark.parametrize(
    ("method", "entries", "expected_code"),
    [
        (
            "resources/list",
            [
                {"uri": "file:///same", "name": "first"},
                {"uri": "file:///same", "name": "second"},
            ],
            "MCP-LISTS-003",
        ),
        ("resources/list", [{"uri": "", "name": "empty"}], "MCP-LISTS-002"),
        (
            "resources/list",
            [{"uri": "file:///bad", "name": "bad", "annotations": []}],
            "MCP-LISTS-004",
        ),
        (
            "prompts/list",
            [{"name": "review"}, {"name": "review"}],
            "MCP-LISTS-003",
        ),
        (
            "prompts/list",
            [{"name": "review", "arguments": [{"name": "code", "required": "yes"}]}],
            "MCP-LISTS-004",
        ),
        ("prompts/list", [{"name": " "}], "MCP-LISTS-002"),
    ],
)
def test_resource_and_prompt_list_reject_malformed_descriptors(
    method: str,
    entries: list[dict[str, object]],
    expected_code: str,
) -> None:
    result = validate_transcript(_build_list_transcript(method, entries))

    assert not result.valid
    assert expected_code in {issue.code for issue in result.issues}


@pytest.mark.parametrize(
    ("method", "stateless", "pages", "expected_code"),
    [
        (
            "resources/list",
            False,
            [(17, None)],
            "MCP-PAGINATION-002",
        ),
        (
            "prompts/list",
            False,
            [(None, 42)],
            "MCP-PAGINATION-001",
        ),
        (
            "resources/list",
            False,
            [("cursor-a", "cursor-b"), ("cursor-b", "cursor-a")],
            "MCP-PAGINATION-003",
        ),
    ],
)
def test_list_pagination_rejects_invalid_or_repeating_cursors(
    method: str,
    stateless: bool,
    pages: list[tuple[object | None, object | None]],
    expected_code: str,
) -> None:
    result = validate_transcript(
        _build_list_transcript(method, [], stateless=stateless, pages=pages)
    )

    assert not result.valid
    assert expected_code in {issue.code for issue in result.issues}


def test_stateless_resource_and_prompt_lists_require_safe_cache_hints() -> None:
    for method in ("resources/list", "prompts/list"):
        result = validate_transcript(
            _build_list_transcript(
                method,
                [],
                stateless=True,
                cache_ttl=-1,
                cache_scope="shared",
            )
        )

        codes = {issue.code for issue in result.issues}
        assert not result.valid
        assert {"MCP-LISTS-005", "MCP-LISTS-006"} <= codes


def test_tools_list_pagination_rejects_cursor_cycles() -> None:
    result = validate_transcript(
        _build_list_transcript(
            "tools/list",
            [{"name": "lookup", "inputSchema": {"type": "object"}}],
            pages=[("cursor-a", "cursor-b"), ("cursor-b", "cursor-a")],
        )
    )

    assert not result.valid
    assert "MCP-PAGINATION-003" in {issue.code for issue in result.issues}


def test_stateless_tools_list_rejects_negative_cache_ttl() -> None:
    result = validate_transcript(
        _build_list_transcript(
            "tools/list",
            [{"name": "lookup", "inputSchema": {"type": "object"}}],
            stateless=True,
            cache_ttl=-1,
        )
    )

    assert not result.valid
    assert "MCP-TOOLS-003" in {issue.code for issue in result.issues}


def test_independent_list_pages_do_not_share_cursor_cycle_state() -> None:
    result = validate_transcript(
        _build_list_transcript(
            "resources/list",
            [],
            pages=[(None, "page-two"), (None, "page-two")],
        )
    )

    assert result.valid
    assert result.issues == ()


def _build_read_get_transcript(
    method: str,
    params: dict[str, object],
    result: dict[str, object],
    *,
    stateless: bool = False,
) -> ProtocolTranscript:
    messages: list[dict[str, object]] = []
    if not stateless:
        messages.extend(
            [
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
                            "capabilities": {},
                            "serverInfo": {"name": "demo", "version": "1"},
                        },
                    },
                },
                {
                    "direction": "client",
                    "message": {"jsonrpc": "2.0", "method": "notifications/initialized"},
                },
            ]
        )
    request_params = dict(params)
    response_result = dict(result)
    if stateless:
        request_params["_meta"] = {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        }
        response_result.setdefault("resultType", "complete")
    messages.extend(
        [
            {
                "direction": "client",
                "message": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": method,
                    "params": request_params,
                },
            },
            {
                "direction": "server",
                "message": {"jsonrpc": "2.0", "id": 2, "result": response_result},
            },
        ]
    )
    return ProtocolTranscript.model_validate({"schema_version": 1, "messages": messages})


@pytest.mark.parametrize("stateless", [False, True])
def test_resources_read_accepts_text_and_blob_contents(stateless: bool) -> None:
    read_result: dict[str, object] = {
        "contents": [
            {
                "uri": "file:///workspace/README.md",
                "mimeType": "text/markdown",
                "text": "# Project",
            },
            {
                "uri": "file:///workspace/image.png",
                "mimeType": "image/png",
                "blob": "aGVsbG8=",
            },
        ]
    }
    if stateless:
        read_result.update({"ttlMs": 0, "cacheScope": "private"})
    result = validate_transcript(
        _build_read_get_transcript(
            "resources/read",
            {"uri": "file:///workspace/README.md"},
            read_result,
            stateless=stateless,
        )
    )

    assert result.valid
    assert result.issues == ()


@pytest.mark.parametrize(
    ("contents", "expected_code"),
    [
        (None, "MCP-READ-002"),
        ([{"uri": "file:///missing-body"}], "MCP-READ-003"),
        ([{"uri": "file:///both", "text": "text", "blob": "YQ=="}], "MCP-READ-003"),
        ([{"uri": "", "text": "text"}], "MCP-READ-003"),
        ([{"uri": "file:///bad", "text": "text", "mimeType": []}], "MCP-READ-003"),
    ],
)
def test_resources_read_rejects_malformed_contents(
    contents: object,
    expected_code: str,
) -> None:
    result_value: dict[str, object] = {}
    if contents is not None:
        result_value["contents"] = contents
    result = validate_transcript(
        _build_read_get_transcript(
            "resources/read",
            {"uri": "file:///workspace/file.txt"},
            result_value,
        )
    )

    assert not result.valid
    assert expected_code in {issue.code for issue in result.issues}


@pytest.mark.parametrize(
    ("result_value", "expected_code"),
    [
        ({"contents": []}, "MCP-READ-004"),
        ({"contents": [], "ttlMs": -1, "cacheScope": "private"}, "MCP-READ-004"),
        ({"contents": [], "ttlMs": 0, "cacheScope": "shared"}, "MCP-READ-005"),
        ({"contents": [], "ttlMs": 0, "cacheScope": []}, "MCP-READ-005"),
    ],
)
def test_stateless_resources_read_requires_valid_cache_hints(
    result_value: dict[str, object],
    expected_code: str,
) -> None:
    result = validate_transcript(
        _build_read_get_transcript(
            "resources/read",
            {"uri": "file:///workspace/file.txt"},
            result_value,
            stateless=True,
        )
    )

    assert not result.valid
    assert expected_code in {issue.code for issue in result.issues}


@pytest.mark.parametrize("stateless", [False, True])
def test_prompts_get_accepts_valid_messages(stateless: bool) -> None:
    result = validate_transcript(
        _build_read_get_transcript(
            "prompts/get",
            {"name": "review", "arguments": {"code": "print('hello')"}},
            {
                "description": "Review source code",
                "messages": [
                    {"role": "user", "content": {"type": "text", "text": "Review this code."}},
                    {
                        "role": "assistant",
                        "content": {
                            "type": "resource",
                            "resource": {
                                "uri": "file:///workspace/README.md",
                                "text": "# Project",
                            },
                        },
                    },
                    {
                        "role": "user",
                        "content": {
                            "type": "resource_link",
                            "uri": "file:///workspace/notes.txt",
                            "name": "Notes",
                        },
                    },
                ],
            },
            stateless=stateless,
        )
    )

    assert result.valid
    assert result.issues == ()


@pytest.mark.parametrize(
    ("params", "result_value", "expected_code"),
    [
        ({"name": ""}, {"messages": []}, "MCP-PROMPT-GET-001"),
        (
            {"name": "review", "arguments": {"count": 1}},
            {"messages": []},
            "MCP-PROMPT-GET-002",
        ),
        (
            {"name": "review"},
            {"messages": [{"role": "system", "content": {"type": "text", "text": "x"}}]},
            "MCP-PROMPT-GET-004",
        ),
        (
            {"name": "review"},
            {"messages": [{"role": "user", "content": {"type": "text"}}]},
            "MCP-PROMPT-GET-004",
        ),
        (
            {"name": "review"},
            {"messages": [{"role": [], "content": {"type": "text", "text": "x"}}]},
            "MCP-PROMPT-GET-004",
        ),
        (
            {"name": "review"},
            {"messages": [{"role": "user", "content": {"type": [], "text": "x"}}]},
            "MCP-PROMPT-GET-004",
        ),
        ({"name": "review"}, {"messages": [], "description": []}, "MCP-PROMPT-GET-005"),
    ],
)
def test_prompts_get_rejects_malformed_requests_and_results(
    params: dict[str, object],
    result_value: dict[str, object],
    expected_code: str,
) -> None:
    result = validate_transcript(_build_read_get_transcript("prompts/get", params, result_value))

    assert not result.valid
    assert expected_code in {issue.code for issue in result.issues}


def test_read_and_get_requests_require_completed_legacy_lifecycle() -> None:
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
                            "capabilities": {},
                            "serverInfo": {"name": "demo", "version": "1"},
                        },
                    },
                },
                {
                    "direction": "client",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "resources/read",
                        "params": {"uri": "file:///workspace/file.txt"},
                    },
                },
                {
                    "direction": "server",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "result": {
                            "contents": [{"uri": "file:///workspace/file.txt", "text": "x"}]
                        },
                    },
                },
            ],
        }
    )

    result = validate_transcript(transcript)

    assert not result.valid
    assert "MCP-LIFECYCLE-001" in {issue.code for issue in result.issues}


@pytest.mark.parametrize("stateless", [False, True])
def test_resource_template_list_accepts_valid_descriptors(stateless: bool) -> None:
    result = validate_transcript(
        _build_list_transcript(
            "resources/templates/list",
            [
                {
                    "uriTemplate": "file:///{path}",
                    "name": "Project files",
                    "title": "Project files",
                    "description": "Read project files",
                    "mimeType": "text/plain",
                    "annotations": {"priority": 0.7},
                    "icons": [],
                }
            ],
            stateless=stateless,
        )
    )

    assert result.valid
    assert result.issues == ()


@pytest.mark.parametrize(
    ("entries", "expected_code"),
    [
        (
            [
                {"uriTemplate": "file:///{path}", "name": "Files"},
                {"uriTemplate": "file:///{path}", "name": "Duplicate"},
            ],
            "MCP-LISTS-003",
        ),
        ([{"uriTemplate": "", "name": "Empty"}], "MCP-LISTS-002"),
        (
            [
                {
                    "uriTemplate": "file:///{path}",
                    "name": "Files",
                    "icons": {},
                }
            ],
            "MCP-LISTS-004",
        ),
    ],
)
def test_resource_template_list_rejects_invalid_descriptors(
    entries: list[dict[str, object]],
    expected_code: str,
) -> None:
    result = validate_transcript(_build_list_transcript("resources/templates/list", entries))

    assert not result.valid
    assert expected_code in {issue.code for issue in result.issues}


def test_resource_template_list_pagination_detects_cursor_cycles() -> None:
    result = validate_transcript(
        _build_list_transcript(
            "resources/templates/list",
            [],
            pages=[("cursor-a", "cursor-b"), ("cursor-b", "cursor-a")],
        )
    )

    assert not result.valid
    assert "MCP-PAGINATION-003" in {issue.code for issue in result.issues}


def _build_mrtr_transcript(
    *,
    initial_method: str = "tools/call",
    initial_params: dict[str, object] | None = None,
    input_required: dict[str, object] | None = None,
    retry_params: dict[str, object] | None = None,
    final_result: dict[str, object] | None = None,
    rounds: list[dict[str, object]] | None = None,
) -> ProtocolTranscript:
    params = initial_params or {"name": "lookup", "arguments": {"query": "metro"}}
    required = input_required or {
        "resultType": "input_required",
        "inputRequests": {
            "confirm": {
                "method": "elicitation/create",
                "params": {
                    "mode": "form",
                    "message": "Confirm the lookup",
                    "requestedSchema": {
                        "type": "object",
                        "properties": {"ok": {"type": "boolean"}},
                    },
                },
            }
        },
        "requestState": "opaque-state",
    }
    capabilities = {
        "elicitation": {"form": {}},
        "sampling": {},
        "roots": {},
    }
    messages: list[dict[str, object]] = []

    def add_exchange(
        request_id: int,
        request_params: dict[str, object],
        response_result: dict[str, object],
    ) -> None:
        request_meta = {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": capabilities,
        }
        request = dict(request_params)
        request["_meta"] = request_meta
        messages.extend(
            [
                {
                    "direction": "client",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "method": initial_method,
                        "params": request,
                    },
                },
                {
                    "direction": "server",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": response_result,
                    },
                },
            ]
        )

    add_exchange(1, params, required)
    for round_index, round_data in enumerate(rounds or [], start=2):
        add_exchange(
            round_index,
            round_data["params"],  # type: ignore[arg-type]
            round_data["result"],  # type: ignore[arg-type]
        )
    if retry_params is not None and final_result is not None:
        add_exchange(len(messages) // 2 + 1, retry_params, final_result)
    return ProtocolTranscript.model_validate({"schema_version": 1, "messages": messages})


def test_stateless_mrtr_accepts_input_requests_and_state_echo() -> None:
    result = validate_transcript(
        _build_mrtr_transcript(
            retry_params={
                "name": "lookup",
                "arguments": {"query": "metro"},
                "inputResponses": {"confirm": {"action": "accept", "content": {"ok": True}}},
                "requestState": "opaque-state",
            },
            final_result={"resultType": "complete", "content": [{"type": "text", "text": "ok"}]},
        )
    )

    assert result.valid
    assert result.issues == ()


def test_stateless_mrtr_accepts_multiple_input_required_rounds() -> None:
    second_required = {
        "resultType": "input_required",
        "inputRequests": {
            "roots": {"method": "roots/list", "params": {}},
        },
        "requestState": "state-two",
    }
    result = validate_transcript(
        _build_mrtr_transcript(
            rounds=[
                {
                    "params": {
                        "name": "lookup",
                        "arguments": {"query": "metro"},
                        "inputResponses": {
                            "confirm": {"action": "accept", "content": {"ok": True}}
                        },
                        "requestState": "opaque-state",
                    },
                    "result": second_required,
                }
            ],
            retry_params={
                "name": "lookup",
                "arguments": {"query": "metro"},
                "inputResponses": {"roots": {"roots": [{"uri": "file:///workspace"}]}},
                "requestState": "state-two",
            },
            final_result={"resultType": "complete", "content": []},
        )
    )

    assert result.valid
    assert result.issues == ()


@pytest.mark.parametrize(
    ("required", "expected_code"),
    [
        ({"resultType": "input_required"}, "MCP-MRTR-002"),
        (
            {"resultType": "input_required", "inputRequests": []},
            "MCP-MRTR-003",
        ),
        (
            {
                "resultType": "input_required",
                "inputRequests": {
                    "confirm": {"method": "elicitation/create", "params": {"mode": "unknown"}}
                },
            },
            "MCP-MRTR-004",
        ),
    ],
)
def test_stateless_mrtr_rejects_malformed_input_required(
    required: dict[str, object],
    expected_code: str,
) -> None:
    result = validate_transcript(_build_mrtr_transcript(input_required=required))

    assert not result.valid
    assert expected_code in {issue.code for issue in result.issues}


@pytest.mark.parametrize(
    ("retry_params", "expected_code"),
    [
        (
            {
                "name": "lookup",
                "arguments": {"query": "metro"},
                "inputResponses": {"wrong": {"action": "accept"}},
                "requestState": "opaque-state",
            },
            "MCP-MRTR-010",
        ),
        (
            {
                "name": "lookup",
                "arguments": {"query": "metro"},
                "inputResponses": {"confirm": {"action": "accept"}},
                "requestState": "tampered",
            },
            "MCP-MRTR-008",
        ),
        (
            {
                "name": "lookup",
                "arguments": {"query": "metro"},
                "inputResponses": {"confirm": {"action": "maybe"}},
                "requestState": "opaque-state",
            },
            "MCP-MRTR-011",
        ),
        (
            {
                "name": "lookup",
                "arguments": {"query": "metro"},
                "inputResponses": {"confirm": {"action": "accept"}},
            },
            "MCP-MRTR-008",
        ),
    ],
)
def test_stateless_mrtr_rejects_invalid_retry_payloads(
    retry_params: dict[str, object],
    expected_code: str,
) -> None:
    final_result = {"resultType": "complete", "content": []}
    result = validate_transcript(
        _build_mrtr_transcript(retry_params=retry_params, final_result=final_result)
    )

    assert not result.valid
    assert expected_code in {issue.code for issue in result.issues}


def test_stateless_mrtr_retry_requires_new_request_id() -> None:
    transcript = _build_mrtr_transcript(
        retry_params={
            "name": "lookup",
            "arguments": {"query": "metro"},
            "inputResponses": {"confirm": {"action": "accept"}},
            "requestState": "opaque-state",
        },
        final_result={"resultType": "complete", "content": []},
    )
    payload = transcript.model_dump()
    payload["messages"][-2]["message"]["id"] = 1
    payload["messages"][-1]["message"]["id"] = 1

    result = validate_transcript(ProtocolTranscript.model_validate(payload))

    assert not result.valid
    assert "MCP-MRTR-007" in {issue.code for issue in result.issues}


def test_stateless_mrtr_is_rejected_for_unsupported_request_method() -> None:
    transcript = _build_mrtr_transcript(
        initial_method="tools/list",
        initial_params={},
        input_required={"resultType": "input_required", "requestState": "opaque-state"},
    )

    result = validate_transcript(transcript)

    assert not result.valid
    assert "MCP-MRTR-001" in {issue.code for issue in result.issues}


@pytest.mark.parametrize(
    ("method", "params"),
    [
        ("tools/call", {"name": "lookup", "arguments": {"query": "metro"}}),
        ("resources/read", {"uri": "file:///workspace/notes.txt"}),
        ("prompts/get", {"name": "review"}),
    ],
)
def test_stateless_mrtr_is_supported_for_each_interactive_method(
    method: str,
    params: dict[str, object],
) -> None:
    result = validate_transcript(
        _build_mrtr_transcript(
            initial_method=method,
            initial_params=params,
        )
    )

    assert result.valid
    assert result.issues == ()


def test_stateless_mrtr_supports_request_state_without_input_requests() -> None:
    result = validate_transcript(
        _build_mrtr_transcript(
            input_required={
                "resultType": "input_required",
                "requestState": "opaque-state-only",
            },
            retry_params={
                "name": "lookup",
                "arguments": {"query": "metro"},
                "requestState": "opaque-state-only",
            },
            final_result={"resultType": "complete", "content": []},
        )
    )

    assert result.valid
    assert result.issues == ()


def test_stateless_mrtr_rejects_retry_with_changed_original_parameters() -> None:
    result = validate_transcript(
        _build_mrtr_transcript(
            retry_params={
                "name": "lookup",
                "arguments": {"query": "different"},
                "inputResponses": {"confirm": {"action": "accept"}},
                "requestState": "opaque-state",
            },
            final_result={"resultType": "complete", "content": []},
        )
    )

    assert not result.valid
    assert "MCP-MRTR-006" in {issue.code for issue in result.issues}


def test_stateless_mrtr_rejects_unrecognized_result_type_without_crashing() -> None:
    transcript = _build_mrtr_transcript(
        input_required={"resultType": [], "requestState": "opaque-state"}
    )

    result = validate_transcript(transcript)

    assert not result.valid
    assert "MCP-STATELESS-007" in {issue.code for issue in result.issues}


def test_stateless_mrtr_checks_elicitation_mode_capability() -> None:
    transcript = _build_mrtr_transcript()
    payload = transcript.model_dump()
    request_meta = payload["messages"][0]["message"]["params"]["_meta"]
    request_meta["io.modelcontextprotocol/clientCapabilities"]["elicitation"] = {"url": {}}

    result = validate_transcript(ProtocolTranscript.model_validate(payload))

    assert not result.valid
    assert "MCP-MRTR-005" in {issue.code for issue in result.issues}


def test_stateless_mrtr_accepts_sampling_input_response_without_optional_stop_reason() -> None:
    result = validate_transcript(
        _build_mrtr_transcript(
            input_required={
                "resultType": "input_required",
                "inputRequests": {
                    "sample": {
                        "method": "sampling/createMessage",
                        "params": {
                            "messages": [
                                {
                                    "role": "user",
                                    "content": {"type": "text", "text": "Summarize this."},
                                }
                            ],
                            "maxTokens": 128,
                        },
                    }
                },
            },
            retry_params={
                "name": "lookup",
                "arguments": {"query": "metro"},
                "inputResponses": {
                    "sample": {
                        "role": "assistant",
                        "content": [{"type": "text", "text": "A short summary."}],
                        "model": "example-model",
                    }
                },
            },
            final_result={"resultType": "complete", "content": []},
        )
    )

    assert result.valid
    assert result.issues == ()


def test_stateless_mrtr_rejects_malformed_sampling_response_role() -> None:
    result = validate_transcript(
        _build_mrtr_transcript(
            input_required={
                "resultType": "input_required",
                "inputRequests": {
                    "sample": {
                        "method": "sampling/createMessage",
                        "params": {"messages": [], "maxTokens": 64},
                    }
                },
            },
            retry_params={
                "name": "lookup",
                "arguments": {"query": "metro"},
                "inputResponses": {
                    "sample": {
                        "role": [],
                        "content": {"type": "text", "text": "x"},
                        "model": "example-model",
                    }
                },
            },
            final_result={"resultType": "complete", "content": []},
        )
    )

    assert not result.valid
    assert "MCP-MRTR-011" in {issue.code for issue in result.issues}


def test_stateless_mrtr_disambiguates_concurrent_identical_requests_by_state() -> None:
    meta = {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"form": {}}},
    }
    base_params = {"name": "lookup", "arguments": {"query": "metro"}}
    first_input = {
        "resultType": "input_required",
        "inputRequests": {
            "confirm-one": {
                "method": "elicitation/create",
                "params": {
                    "mode": "form",
                    "message": "Confirm first request",
                    "requestedSchema": {"type": "object", "properties": {}},
                },
            }
        },
        "requestState": "state-one",
    }
    second_input = {
        "resultType": "input_required",
        "inputRequests": {
            "confirm-two": {
                "method": "elicitation/create",
                "params": {
                    "mode": "form",
                    "message": "Confirm second request",
                    "requestedSchema": {"type": "object", "properties": {}},
                },
            }
        },
        "requestState": "state-two",
    }
    retry_params = {
        **base_params,
        "inputResponses": {"confirm-two": {"action": "accept"}},
        "requestState": "state-two",
        "_meta": meta,
    }
    transcript = ProtocolTranscript.model_validate(
        {
            "schema_version": 1,
            "messages": [
                {
                    "direction": "client",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {**base_params, "_meta": meta},
                    },
                },
                {
                    "direction": "client",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {**base_params, "_meta": meta},
                    },
                },
                {
                    "direction": "server",
                    "message": {"jsonrpc": "2.0", "id": 1, "result": first_input},
                },
                {
                    "direction": "server",
                    "message": {"jsonrpc": "2.0", "id": 2, "result": second_input},
                },
                {
                    "direction": "client",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": retry_params,
                    },
                },
                {
                    "direction": "server",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "result": {"resultType": "complete", "content": []},
                    },
                },
            ],
        }
    )

    result = validate_transcript(transcript)

    assert result.valid
    assert result.issues == ()


def test_stateless_mrtr_allows_empty_input_responses_without_input_requests() -> None:
    result = validate_transcript(
        _build_mrtr_transcript(
            input_required={
                "resultType": "input_required",
                "requestState": "opaque-state-only",
            },
            retry_params={
                "name": "lookup",
                "arguments": {"query": "metro"},
                "inputResponses": {},
                "requestState": "opaque-state-only",
            },
            final_result={"resultType": "complete", "content": []},
        )
    )

    assert result.valid
    assert result.issues == ()


@pytest.mark.parametrize("stateless", [False, True])
def test_tools_call_accepts_valid_request_and_result(stateless: bool) -> None:
    result = validate_transcript(
        _build_read_get_transcript(
            "tools/call",
            {"name": "lookup", "arguments": {"query": "metro"}},
            {
                "content": [{"type": "text", "text": "Found three stations."}],
                "isError": False,
                "structuredContent": {"count": 3},
                "_meta": {},
            },
            stateless=stateless,
        )
    )

    assert result.valid
    assert result.issues == ()


@pytest.mark.parametrize(
    ("params", "expected_code"),
    [
        ({}, "MCP-CALL-002"),
        ({"name": ""}, "MCP-CALL-002"),
        ({"name": "lookup", "arguments": []}, "MCP-CALL-003"),
    ],
)
def test_tools_call_rejects_malformed_requests(
    params: dict[str, object],
    expected_code: str,
) -> None:
    result = validate_transcript(_build_read_get_transcript("tools/call", params, {"content": []}))

    assert not result.valid
    assert expected_code in {issue.code for issue in result.issues}


@pytest.mark.parametrize(
    ("result_value", "expected_code"),
    [
        ({"content": "not-an-array"}, "MCP-CALL-005"),
        ({"content": [{"type": "unknown"}]}, "MCP-CALL-006"),
        ({"content": [], "isError": "false"}, "MCP-CALL-007"),
        ({"content": [], "structuredContent": []}, "MCP-CALL-008"),
        ({"content": [], "_meta": []}, "MCP-CALL-009"),
    ],
)
def test_tools_call_rejects_malformed_results(
    result_value: dict[str, object],
    expected_code: str,
) -> None:
    result = validate_transcript(
        _build_read_get_transcript("tools/call", {"name": "lookup"}, result_value)
    )

    assert not result.valid
    assert expected_code in {issue.code for issue in result.issues}


def test_tools_call_requires_completed_legacy_lifecycle() -> None:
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
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "lookup"},
                    },
                },
                {
                    "direction": "server",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "result": {"content": []},
                    },
                },
            ],
        }
    )

    result = validate_transcript(transcript)

    assert not result.valid
    assert "MCP-LIFECYCLE-001" in {issue.code for issue in result.issues}


def _build_resource_subscription_transcript(
    exchanges: list[tuple[str, dict[str, object], dict[str, object] | None]] | None = None,
    notifications: list[dict[str, object]] | None = None,
    *,
    subscribe_capability: bool = True,
) -> ProtocolTranscript:
    capabilities: dict[str, object] = {"resources": {}}
    if subscribe_capability:
        capabilities["resources"] = {"subscribe": True}
    messages: list[dict[str, object]] = [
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
                    "capabilities": capabilities,
                    "serverInfo": {"name": "demo", "version": "1"},
                },
            },
        },
        {
            "direction": "client",
            "message": {"jsonrpc": "2.0", "method": "notifications/initialized"},
        },
    ]
    request_id = 2
    for method, params, result in exchanges or []:
        messages.append(
            {
                "direction": "client",
                "message": {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "method": method,
                    "params": params,
                },
            }
        )
        if result is not None:
            messages.append(
                {
                    "direction": "server",
                    "message": {"jsonrpc": "2.0", "id": request_id, "result": result},
                }
            )
        request_id += 1
    for params in notifications or []:
        messages.append(
            {
                "direction": "server",
                "message": {
                    "jsonrpc": "2.0",
                    "method": "notifications/resources/updated",
                    "params": params,
                },
            }
        )
    return ProtocolTranscript.model_validate({"schema_version": 1, "messages": messages})


def test_resource_subscription_accepts_subscribe_and_update() -> None:
    result = validate_transcript(
        _build_resource_subscription_transcript(
            exchanges=[("resources/subscribe", {"uri": "file:///workspace/a.txt"}, {})],
            notifications=[{"uri": "file:///workspace/a.txt"}],
        )
    )

    assert result.valid
    assert result.issues == ()


def test_resource_subscription_accepts_unsubscribe() -> None:
    result = validate_transcript(
        _build_resource_subscription_transcript(
            exchanges=[
                ("resources/subscribe", {"uri": "file:///workspace/a.txt"}, {}),
                ("resources/unsubscribe", {"uri": "file:///workspace/a.txt"}, {}),
            ],
        )
    )

    assert result.valid
    assert result.issues == ()


def test_resource_subscription_accepts_hierarchical_subresource_updates() -> None:
    result = validate_transcript(
        _build_resource_subscription_transcript(
            exchanges=[("resources/subscribe", {"uri": "file:///workspace"}, {})],
            notifications=[{"uri": "file:///workspace/project/a.txt"}],
        )
    )

    assert result.valid
    assert result.issues == ()


def test_resource_subscription_handles_malformed_uri_without_crashing() -> None:
    result = validate_transcript(
        _build_resource_subscription_transcript(
            exchanges=[("resources/subscribe", {"uri": "http://[invalid"}, {})],
            notifications=[{"uri": "file:///workspace/a.txt"}],
        )
    )

    assert not result.valid
    assert "MCP-SUBSCRIPTION-008" in {issue.code for issue in result.issues}


def test_resource_subscription_rejects_update_without_active_subscription() -> None:
    result = validate_transcript(
        _build_resource_subscription_transcript(
            notifications=[{"uri": "file:///workspace/a.txt"}],
        )
    )

    assert not result.valid
    assert "MCP-SUBSCRIPTION-008" in {issue.code for issue in result.issues}


def test_resource_subscription_requires_server_capability() -> None:
    result = validate_transcript(
        _build_resource_subscription_transcript(
            exchanges=[("resources/subscribe", {"uri": "file:///workspace/a.txt"}, {})],
            subscribe_capability=False,
        )
    )

    assert not result.valid
    assert "MCP-SUBSCRIPTION-003" in {issue.code for issue in result.issues}


@pytest.mark.parametrize(
    ("method", "params", "expected_code"),
    [
        ("resources/subscribe", {}, "MCP-SUBSCRIPTION-002"),
        ("resources/unsubscribe", {"uri": ""}, "MCP-SUBSCRIPTION-002"),
        ("resources/unsubscribe", {"uri": "file:///not-subscribed"}, "MCP-SUBSCRIPTION-005"),
    ],
)
def test_resource_subscription_rejects_invalid_requests(
    method: str,
    params: dict[str, object],
    expected_code: str,
) -> None:
    result = validate_transcript(
        _build_resource_subscription_transcript(
            exchanges=[(method, params, {})],
        )
    )

    assert not result.valid
    assert expected_code in {issue.code for issue in result.issues}


def test_resource_subscription_rejects_notification_after_unsubscribe() -> None:
    result = validate_transcript(
        _build_resource_subscription_transcript(
            exchanges=[
                ("resources/subscribe", {"uri": "file:///workspace/a.txt"}, {}),
                ("resources/unsubscribe", {"uri": "file:///workspace/a.txt"}, {}),
            ],
            notifications=[{"uri": "file:///workspace/a.txt"}],
        )
    )

    assert not result.valid
    assert "MCP-SUBSCRIPTION-008" in {issue.code for issue in result.issues}


def test_stateless_profile_rejects_legacy_resource_subscription_methods() -> None:
    metadata = {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
    }
    transcript = ProtocolTranscript.model_validate(
        {
            "schema_version": 1,
            "messages": [
                {
                    "direction": "client",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "resources/subscribe",
                        "params": {"uri": "file:///workspace/a.txt", "_meta": metadata},
                    },
                },
                {
                    "direction": "server",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {"resultType": "complete"},
                    },
                },
            ],
        }
    )

    result = validate_transcript(transcript)

    assert not result.valid
    assert "MCP-SUBSCRIPTION-001" in {issue.code for issue in result.issues}


def _build_stateless_subscription_transcript(
    requested_filter: dict[str, object],
    acknowledged_filter: dict[str, object] | None = None,
    events: list[tuple[str, dict[str, object]]] | None = None,
    *,
    include_final_response: bool = False,
    final_subscription_id: object = "listen-1",
    acknowledge_before_events: bool = True,
) -> ProtocolTranscript:
    subscription_id = "listen-1"
    metadata = {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
    }
    messages: list[dict[str, object]] = [
        {
            "direction": "client",
            "message": {
                "jsonrpc": "2.0",
                "id": subscription_id,
                "method": "subscriptions/listen",
                "params": {"_meta": metadata, "notifications": requested_filter},
            },
        }
    ]

    def add_acknowledgement() -> None:
        messages.append(
            {
                "direction": "server",
                "message": {
                    "jsonrpc": "2.0",
                    "method": "notifications/subscriptions/acknowledged",
                    "params": {
                        "_meta": {"io.modelcontextprotocol/subscriptionId": subscription_id},
                        "notifications": (
                            acknowledged_filter
                            if acknowledged_filter is not None
                            else requested_filter
                        ),
                    },
                },
            }
        )

    def add_events() -> None:
        for method, params in events or []:
            event_params = dict(params)
            event_params["_meta"] = {"io.modelcontextprotocol/subscriptionId": subscription_id}
            messages.append(
                {
                    "direction": "server",
                    "message": {
                        "jsonrpc": "2.0",
                        "method": method,
                        "params": event_params,
                    },
                }
            )

    if acknowledge_before_events:
        add_acknowledgement()
        add_events()
    else:
        add_events()
        add_acknowledgement()

    if include_final_response:
        messages.append(
            {
                "direction": "server",
                "message": {
                    "jsonrpc": "2.0",
                    "id": subscription_id,
                    "result": {
                        "resultType": "complete",
                        "_meta": {"io.modelcontextprotocol/subscriptionId": final_subscription_id},
                    },
                },
            }
        )
    return ProtocolTranscript.model_validate({"schema_version": 1, "messages": messages})


def test_stateless_subscription_accepts_acknowledged_resource_update_and_stream_end() -> None:
    result = validate_transcript(
        _build_stateless_subscription_transcript(
            {"resourceSubscriptions": ["file:///workspace"]},
            events=[
                (
                    "notifications/resources/updated",
                    {"uri": "file:///workspace/project/a.txt"},
                )
            ],
            include_final_response=True,
        )
    )

    assert result.valid
    assert result.issues == ()


def test_stateless_subscription_accepts_acknowledged_open_stream_without_final_response() -> None:
    result = validate_transcript(
        _build_stateless_subscription_transcript(
            {"toolsListChanged": True},
            events=[("notifications/tools/list_changed", {})],
        )
    )

    assert result.valid
    assert result.issues == ()


def test_stateless_subscription_rejects_stream_without_acknowledgement() -> None:
    result = validate_transcript(
        _build_stateless_subscription_transcript(
            {"toolsListChanged": True},
            acknowledge_before_events=False,
            events=[("notifications/tools/list_changed", {})],
        )
    )

    assert not result.valid
    assert "MCP-SUBSCRIPTIONS-011" in {issue.code for issue in result.issues}


def test_stateless_subscription_rejects_acknowledged_filter_outside_request() -> None:
    result = validate_transcript(
        _build_stateless_subscription_transcript(
            {},
            acknowledged_filter={"toolsListChanged": True},
        )
    )

    assert not result.valid
    assert "MCP-SUBSCRIPTIONS-009" in {issue.code for issue in result.issues}


def test_stateless_subscription_rejects_unrequested_notification_type() -> None:
    result = validate_transcript(
        _build_stateless_subscription_transcript(
            {"toolsListChanged": True},
            events=[("notifications/resources/updated", {"uri": "file:///workspace/a.txt"})],
        )
    )

    assert not result.valid
    assert "MCP-SUBSCRIPTIONS-012" in {issue.code for issue in result.issues}


def test_stateless_subscription_rejects_notification_without_subscription_id() -> None:
    transcript = _build_stateless_subscription_transcript(
        {"toolsListChanged": True},
        events=[("notifications/tools/list_changed", {})],
    )
    payload = transcript.model_dump(mode="python")
    notification = payload["messages"][2]["message"]
    notification["params"].pop("_meta")
    result = validate_transcript(ProtocolTranscript.model_validate(payload))

    assert not result.valid
    assert "MCP-SUBSCRIPTIONS-010" in {issue.code for issue in result.issues}


def test_stateless_subscription_result_must_echo_subscription_id() -> None:
    result = validate_transcript(
        _build_stateless_subscription_transcript(
            {"toolsListChanged": True},
            include_final_response=True,
            final_subscription_id="different-id",
        )
    )

    assert not result.valid
    assert "MCP-SUBSCRIPTIONS-014" in {issue.code for issue in result.issues}


def test_stateless_subscription_requires_valid_request_filter() -> None:
    result = validate_transcript(
        _build_stateless_subscription_transcript(
            {"resourceSubscriptions": "not-an-array"},
        )
    )

    assert not result.valid
    assert "MCP-SUBSCRIPTIONS-003" in {issue.code for issue in result.issues}


def test_stateless_subscription_rejects_stream_notification_with_jsonrpc_id() -> None:
    transcript = _build_stateless_subscription_transcript(
        {"toolsListChanged": True},
        events=[("notifications/tools/list_changed", {})],
    )
    payload = transcript.model_dump(mode="python")
    payload["messages"][2]["message"]["id"] = 2
    result = validate_transcript(ProtocolTranscript.model_validate(payload))

    assert not result.valid
    assert "MCP-SUBSCRIPTIONS-016" in {issue.code for issue in result.issues}


def test_stateless_subscription_rejects_resource_acknowledgement_outside_request() -> None:
    result = validate_transcript(
        _build_stateless_subscription_transcript(
            {"resourceSubscriptions": ["file:///workspace/a.txt"]},
            acknowledged_filter={"resourceSubscriptions": ["file:///workspace/b.txt"]},
        )
    )

    assert not result.valid
    assert "MCP-SUBSCRIPTIONS-009" in {issue.code for issue in result.issues}


def test_known_mcp_request_method_requires_jsonrpc_id() -> None:
    fixture = Path("tests/fixtures/protocol-valid.json")
    payload = load_transcript(fixture).model_dump(mode="python")
    payload["messages"][3]["message"].pop("id")
    result = validate_transcript(ProtocolTranscript.model_validate(payload))

    assert not result.valid
    assert "MCP-REQUEST-001" in {issue.code for issue in result.issues}


def test_unknown_extension_notification_may_omit_jsonrpc_id() -> None:
    fixture = Path("tests/fixtures/protocol-valid.json")
    payload = load_transcript(fixture).model_dump(mode="python")
    payload["messages"] = list(payload["messages"])
    payload["messages"].append(
        {
            "direction": "server",
            "message": {
                "jsonrpc": "2.0",
                "method": "vendor/extension-event",
                "params": {"state": "ready"},
            },
        }
    )
    result = validate_transcript(ProtocolTranscript.model_validate(payload))

    assert result.valid
    assert result.issues == ()
