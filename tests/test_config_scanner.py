import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from mcp_assurance.config import ConfigParseError, load_config, parse_config_text
from mcp_assurance.reporting import to_csv, to_html, to_sarif
from mcp_assurance.scanner import scan_document


def test_parses_portable_mcp_servers_format() -> None:
    payload = {"mcpServers": {"demo": {"command": "python"}}}
    document = parse_config_text(json.dumps(payload))
    assert document.format == "mcpServers"
    assert document.profile_id == "portable-mcpservers"
    assert document.profile_revision == "unversioned"
    assert document.profile_status == "documentation-reviewed"
    assert list(document.servers) == ["demo"]


def test_parses_editor_servers_format() -> None:
    payload = {"servers": {"demo": {"type": "stdio", "command": "python"}}}
    document = parse_config_text(json.dumps(payload))
    assert document.format == "servers"
    assert document.profile_id == "vscode-editor-managed"
    assert document.profile_revision == "0695d91131628a77143182333b5bf2a7a57245f4"
    assert document.profile_status == "source-pinned-runtime-schema"


def test_parses_copilot_cli_bare_project_server_map() -> None:
    payload = {
        "localTool": {
            "type": "local",
            "command": "node",
            "args": ["server.js"],
            "env": {"MODE": "test"},
        },
        "remoteTool": {
            "type": "http",
            "url": "https://example.test/mcp",
            "tools": ["lookup"],
        },
    }
    document = parse_config_text(json.dumps(payload))
    assert document.format == "copilotBare"
    assert document.profile_id == "copilot-cli-bare"
    assert document.profile_revision == "documentation-reviewed-2026-12-16"
    assert document.profile_status == "documentation-reviewed"
    assert set(document.servers) == {"localTool", "remoteTool"}


def test_rejects_copilot_bare_map_without_server_entries() -> None:
    with pytest.raises(ConfigParseError, match="Unsupported configuration"):
        parse_config_text('{"name": "not-an-mcp-server"}')


def test_copilot_bare_map_rejects_local_type_for_remote_entry() -> None:
    with pytest.raises(ConfigParseError, match="command"):
        parse_config_text(json.dumps({"demo": {"type": "local", "url": "https://example.test"}}))


def test_parses_vscode_style_jsonc_comments_and_trailing_commas() -> None:
    content = """
    {
      // VS Code editor-managed MCP configuration
      "servers": {
        "demo": {
          "type": "stdio",
          "command": "python",
          "args": ["server.py",],
        },
      },
    }
    """
    document = parse_config_text(content, "mcp.jsonc")
    assert document.format == "servers"
    assert document.servers["demo"]["args"] == ["server.py"]


def test_jsonc_comment_markers_inside_strings_are_preserved() -> None:
    content = r"""
    {
      "mcpServers": {
        "demo": {
          "command": "python",
          "args": ["https://example.test/a//b", "/* not a comment */"],
        }
      }
    }
    """
    document = parse_config_text(content)
    assert document.servers["demo"]["args"] == [
        "https://example.test/a//b",
        "/* not a comment */",
    ]


@pytest.mark.parametrize(
    "content",
    [
        "[]",
        "{}",
        '{"mcpServers": [], "servers": {}}',
        '{"mcpServers": {"bad": []}}',
        '{"mcpServers": {}, "mcpServers": {}}',
        '{"mcpServers": {"demo": {"x": NaN}}}',
        '{"mcpServers": {/* missing terminator',
    ],
)
def test_rejects_unsupported_or_malformed_shapes(content: str) -> None:
    with pytest.raises(ConfigParseError):
        parse_config_text(content)


def test_secret_value_is_never_in_finding() -> None:
    secret = "do-not-leak-this-token"
    payload = {
        "mcpServers": {
            "demo": {
                "command": "python",
                "env": {"API_TOKEN": secret},
            }
        }
    }
    rendered = scan_document(parse_config_text(json.dumps(payload))).model_dump_json()
    assert "MCP-CFG-001" in rendered
    assert "API_TOKEN" in rendered
    assert secret not in rendered


@pytest.mark.parametrize(
    "environment_key",
    ["SUBSCRIPTION_KEY", "OCP_APIM_SUBSCRIPTION_KEY", "subscription-key"],
)
def test_subscription_key_environment_values_are_redacted(environment_key: str) -> None:
    secret = "subscription-environment-secret-must-not-leak"
    payload = {
        "mcpServers": {
            "demo": {"command": "python", "env": {environment_key: secret}},
        }
    }
    result = scan_document(parse_config_text(json.dumps(payload)))
    rendered_reports = (
        result.model_dump_json(),
        to_csv(result),
        json.dumps(to_sarif(result)),
        to_html(result),
    )

    assert "MCP-CFG-001" in result.model_dump_json()
    assert environment_key in result.model_dump_json()
    assert all(secret not in report for report in rendered_reports)


@pytest.mark.parametrize(
    "placeholder",
    ["${API_KEY}", "${input:api-key}", "${env:API_KEY}", "$API_KEY", "$env:API_KEY", "%API_KEY%"],
)
def test_secret_placeholders_are_not_reported_as_literals(placeholder: str) -> None:
    payload = {"mcpServers": {"demo": {"command": "python", "env": {"API_KEY": placeholder}}}}
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-001" not in {item.rule_id for item in findings}


def test_flags_literal_secret_query_parameters_without_disclosing_values() -> None:
    secret = "query-secret-must-not-leak"
    payload = {
        "mcpServers": {"remote": {"url": f"https://example.test/mcp?api_key={secret}&region=west"}}
    }
    result = scan_document(parse_config_text(json.dumps(payload)))
    rendered_reports = (
        result.model_dump_json(),
        to_csv(result),
        json.dumps(to_sarif(result)),
        to_html(result),
    )

    assert "MCP-CFG-008" in result.model_dump_json()
    assert "api_key" in result.model_dump_json()
    assert all(secret not in report for report in rendered_reports)


@pytest.mark.parametrize(
    "parameter",
    [
        "api-token",
        "api_token",
        "x-api-token",
        "x_api_token",
        "x-api-secret",
        "x_api_secret",
        "x-auth-key",
        "x_auth_key",
        "x-amz-security-token",
        "x_amz_security_token",
        "ocp-apim-subscription-key",
        "ocp_apim_subscription_key",
        "x-subscription-key",
        "x_subscription_key",
        "subscription-key",
        "subscription_key",
        "x-goog-api-key",
        "x_goog_api_key",
        "x-rapidapi-key",
        "x_rapidapi_key",
        "x-api-key",
        "x_api_key",
        "x-auth-token",
        "x_auth_token",
        "x-access-token",
        "x_access_token",
        "proxy-authorization",
        "proxy_authorization",
        "cookie",
        "set-cookie",
        "set_cookie",
    ],
)
def test_flags_additional_literal_credential_query_parameters_without_disclosure(
    parameter: str,
) -> None:
    secret = "additional-query-secret-must-not-leak"
    payload = {"mcpServers": {"remote": {"url": f"https://example.test/mcp?{parameter}={secret}"}}}
    result = scan_document(parse_config_text(json.dumps(payload)))
    rendered_reports = (
        result.model_dump_json(),
        to_csv(result),
        json.dumps(to_sarif(result)),
        to_html(result),
    )

    assert "MCP-CFG-008" in result.model_dump_json()
    assert parameter in result.model_dump_json()
    assert all(secret not in report for report in rendered_reports)


@pytest.mark.parametrize(
    "query",
    [
        "token_type=bearer",
        "client_id=public-client",
        "api_key=",
        "access_token=%24%7Benv%3AACCESS_TOKEN%7D",
        "access_token=%24env%3AACCESS_TOKEN",
        "secret=Bearer%20%24env%3AAPI_SECRET",
        "secret=%24%7Bfile%3A%2Frun%2Fsecrets%2Fapi-token%7D",
    ],
)
def test_query_parameters_without_literal_secret_values_are_not_reported(query: str) -> None:
    payload = {"mcpServers": {"remote": {"url": f"https://example.test/mcp?{query}"}}}
    findings = scan_document(parse_config_text(json.dumps(payload))).findings

    assert "MCP-CFG-008" not in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    ("endpoint", "secret"),
    [
        ("https://user:plain-text-secret@example.test/mcp", "plain-text-secret"),
        ("http://api-key:another-secret@example.test:8080/mcp", "another-secret"),
        ("https://user%40tenant:encoded-secret%2Fvalue@example.test/mcp", "encoded-secret"),
        ("https://:password-only@example.test/mcp", "password-only"),
    ],
)
def test_flags_url_embedded_credentials_without_echoing_values(endpoint: str, secret: str) -> None:
    payload = {"mcpServers": {"remote": {"url": endpoint}}}
    result = scan_document(parse_config_text(json.dumps(payload)))
    reports = (
        result.model_dump_json(),
        to_csv(result),
        json.dumps(to_sarif(result)),
        to_html(result),
    )

    assert "MCP-CFG-008" in result.model_dump_json()
    assert "userinfo" in result.model_dump_json()
    assert all(secret not in report for report in reports)


def test_flags_remote_http_but_not_loopback() -> None:
    payload = {
        "mcpServers": {
            "remote": {"url": "http://example.com/mcp"},
            "local": {"url": "http://127.0.0.1:8000/mcp"},
        }
    }
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert [(item.rule_id, item.asset.split("#")[-1]) for item in findings] == [
        ("MCP-CFG-003", "servers/remote")
    ]


def test_flags_shell_command_string() -> None:
    payload = {"mcpServers": {"shell": {"command": "bash", "args": ["-c", "echo test"]}}}
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-002" in {item.rule_id for item in findings}


def test_flags_docker_privileged_mode() -> None:
    payload = {
        "mcpServers": {
            "docker": {
                "command": "docker",
                "args": ["run", "--privileged", "image"],
            }
        }
    }
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-004" in {item.rule_id for item in findings}


def test_file_size_limit(tmp_path: Path) -> None:
    config = tmp_path / "large.json"
    config.write_text(" " * 1_048_577, encoding="utf-8")
    with pytest.raises(ConfigParseError, match="size limit"):
        load_config(config)


def test_file_size_limit_is_enforced_when_file_grows_after_stat(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config = tmp_path / "grown.json"
    config.write_text(" " * 1_048_577, encoding="utf-8")
    monkeypatch.setattr(
        Path,
        "stat",
        lambda self, *args, **kwargs: SimpleNamespace(st_size=1),
    )

    with pytest.raises(ConfigParseError, match="size limit"):
        load_config(config)


def test_text_size_limit_is_enforced_without_file_io() -> None:
    with pytest.raises(ConfigParseError, match="size limit"):
        parse_config_text(" " * 1_048_577)


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://localhost:8000/mcp",
        "http://LOCALHOST.:8000/mcp",
        "http://127.0.0.2:8000/mcp",
        "http://[::1]:8000/mcp",
        "http://[::ffff:127.0.0.1]:8000/mcp",
        "http://service.localhost:8000/mcp",
    ],
)
def test_loopback_http_endpoints_are_not_reported(endpoint: str) -> None:
    payload = {"mcpServers": {"local": {"url": endpoint}}}
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-003" not in {item.rule_id for item in findings}


def test_docker_named_volume_is_not_reported_as_host_access() -> None:
    payload = {
        "mcpServers": {
            "docker": {
                "command": "docker",
                "args": ["run", "-v", "app-data:/data", "image"],
            }
        }
    }
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-004" not in {item.rule_id for item in findings}


def test_docker_short_flag_named_volume_is_not_reported_as_host_access() -> None:
    payload = {
        "mcpServers": {
            "docker": {
                "command": "docker",
                "args": ["run", "-v=app-data:/data", "image"],
            }
        }
    }
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-004" not in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    "args",
    [
        ["run", "-v", "/:/host", "image"],
        ["run", "-v=/:/host", "image"],
        ["run", "-v=/var/run/docker.sock:/var/run/docker.sock", "image"],
        ["run", "--volume", "/:/host", "image"],
        ["run", "--volume=/:/host", "image"],
        ["run", "--mount", "type=bind,source=/,target=/host", "image"],
        ["run", "--mount=type=bind,src=/,target=/host", "image"],
        ["run", "-v", "/var/run/docker.sock:/var/run/docker.sock", "image"],
        ["run", "--volume=/run/docker.sock:/run/docker.sock", "image"],
        ["run", "-v", "/var/run/../run/docker.sock/:/socket", "image"],
        ["run", "--mount=type=bind,source=/tmp/../,target=/host", "image"],
        ["run", "--volume=//var/run/docker.sock:/socket", "image"],
        ["run", "--pid", "host", "image"],
        ["run", "--pid=host", "image"],
        ["run", "--privileged", "image"],
    ],
)
def test_docker_host_access_patterns_are_reported(args: list[str]) -> None:
    payload = {"mcpServers": {"docker": {"command": "docker", "args": args}}}
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-004" in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    "args",
    [
        ["run", "-v=/VAR/RUN/DOCKER.SOCK:/data", "image"],
        ["run", "--volume=/VAR/RUN/DOCKER.SOCK:/data", "image"],
        ["run", "--mount=type=bind,source=/VAR/RUN/DOCKER.SOCK,target=/data", "image"],
    ],
)
def test_docker_case_distinct_paths_are_not_reported_as_sensitive(
    args: list[str],
) -> None:
    payload = {"mcpServers": {"docker": {"command": "docker", "args": args}}}
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-004" not in {item.rule_id for item in findings}


def test_rejects_non_finite_overflowing_json_float() -> None:
    with pytest.raises(ConfigParseError, match="Non-finite"):
        parse_config_text('{"mcpServers":{"demo":{"value":1e999}}}')


def test_rejects_integer_too_large_for_runtime_parser() -> None:
    with pytest.raises(ConfigParseError, match="Invalid JSON number"):
        parse_config_text('{"mcpServers":{"demo":{"value":' + "9" * 5000 + "}}}")


@pytest.mark.parametrize(
    "entry",
    [
        {
            "type": "http",
            "url": "https://example.test/mcp",
            "headers": {"Authorization": "${TOKEN}"},
        },
        {
            "type": "stdio",
            "command": "python",
            "args": ["server.py"],
            "env": {"TOKEN": "${TOKEN}"},
        },
    ],
)
def test_accepts_portable_client_server_shapes(entry: dict[str, object]) -> None:
    document = parse_config_text(json.dumps({"mcpServers": {"demo": entry}}))
    assert "demo" in document.servers


def test_accepts_vscode_editor_managed_environment_values() -> None:
    entry = {
        "type": "stdio",
        "command": "python",
        "args": ["server.py"],
        "env": {"PORT": 3000, "OPTIONAL": None, "API_KEY": "${input:api-key}"},
        "envFile": "${workspaceFolder}/.env",
        "sandboxEnabled": True,
        "sandbox": {"filesystem": {"allowWrite": ["${workspaceFolder}"]}},
        "dev": {"watch": ["src/**/*.py"]},
    }
    document = parse_config_text(json.dumps({"servers": {"demo": entry}}))
    assert document.servers["demo"]["env"]["PORT"] == 3000


@pytest.mark.parametrize(
    ("root", "entry"),
    [
        ("mcpServers", {"type": "grpc", "command": "python"}),
        ("mcpServers", {"type": "local", "command": "node"}),
        ("mcpServers", {"command": "python", "args": "server.py"}),
        ("mcpServers", {"command": "python", "env": {"PORT": 3000}}),
        ("mcpServers", {"type": "http", "url": 42}),
        ("mcpServers", {"type": "http", "headers": {"Authorization": 42}}),
        ("servers", {"type": "stdio", "command": "python", "env": {"FLAG": True}}),
        ("servers", {"type": "stdio", "command": "python", "sandboxEnabled": "yes"}),
        ("servers", {"type": "http", "oauth": "invalid"}),
    ],
)
def test_rejects_malformed_client_specific_server_fields(
    root: str,
    entry: dict[str, object],
) -> None:
    with pytest.raises(ConfigParseError):
        parse_config_text(json.dumps({root: {"demo": entry}}))


def test_docker_non_sensitive_bind_mount_is_not_reported() -> None:
    payload = {
        "mcpServers": {
            "docker": {
                "command": "docker",
                "args": [
                    "run",
                    "--mount",
                    "type=bind,source=/workspace/data,target=/data",
                    "image",
                ],
            }
        }
    }
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-004" not in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("python", ["-c", "print('not a shell')"]),
        ("bash", ["server.sh"]),
        ("pwsh", ["-File", "server.ps1"]),
    ],
)
def test_direct_commands_without_shell_string_switch_are_not_reported(
    command: str,
    args: list[str],
) -> None:
    payload = {"mcpServers": {"demo": {"command": command, "args": args}}}
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-002" not in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ({"type": "stdio"}, "command"),
        ({"type": "http"}, "url"),
        ({"type": "sse"}, "url"),
        ({"type": "http", "command": "python"}, "url"),
        ({"type": "stdio", "url": "https://example.test/mcp"}, "command"),
        (
            {"type": "http", "command": "python", "url": "https://example.test/mcp"},
            "command/url",
        ),
        ({"command": "python", "url": "https://example.test/mcp"}, "command/url"),
        ({"type": "http", "url": "file:///etc/passwd"}, "url"),
        ({"type": "http", "url": "https://user:password@example.test/mcp"}, "url"),
        ({"type": "http", "url": "https://example.test:invalid/mcp"}, "url"),
        ({"type": "http", "url": "http://[::1"}, "url"),
        ({"type": "http", "url": "http://[::1]x/mcp"}, "url"),
        ({"command": "   "}, "command"),
    ],
)
def test_rejects_transport_inconsistent_or_unsafe_endpoint_shapes(
    entry: dict[str, object],
    message: str,
) -> None:
    with pytest.raises(ConfigParseError, match=message):
        parse_config_text(json.dumps({"mcpServers": {"demo": entry}}))


def test_accepts_stdio_command_without_explicit_transport_type() -> None:
    document = parse_config_text(json.dumps({"mcpServers": {"demo": {"command": "python"}}}))
    assert document.servers["demo"]["command"] == "python"


def test_accepts_remote_http_url_without_explicit_transport_type() -> None:
    document = parse_config_text(
        json.dumps({"mcpServers": {"demo": {"url": "https://example.test/mcp"}}})
    )
    assert document.servers["demo"]["url"] == "https://example.test/mcp"


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        (
            {"type": "stdio", "transport": "http", "command": "python"},
            "type/transport",
        ),
        (
            {"type": "http", "transport": "sse", "url": "https://example.test/mcp"},
            "type/transport",
        ),
        ({"url": "https://example.test/mcp", "transport": "stdio"}, "transport"),
        ({"url": "https://example.test/mcp", "transport": "grpc"}, "transport"),
        ({"disabled": "false", "command": "python"}, "disabled"),
        ({"disabledTools": "delete", "command": "python"}, "disabledTools"),
        ({"oauthScopes": "read", "url": "https://example.test/mcp"}, "oauthScopes"),
        ({"oauthClientSecret": 123, "url": "https://example.test/mcp"}, "oauthClientSecret"),
        ({"name": "missing-connection"}, "command/url"),
    ],
)
def test_rejects_malformed_devin_or_portable_server_options(
    entry: dict[str, object],
    message: str,
) -> None:
    with pytest.raises(ConfigParseError, match=message):
        parse_config_text(json.dumps({"mcpServers": {"demo": entry}}))


def test_accepts_devin_http_transport_and_oauth_options() -> None:
    entry = {
        "url": "https://example.test/mcp",
        "transport": "http",
        "oauthClientId": "client-id",
        "oauthClientSecret": "${env:CLIENT_SECRET}",
        "oauthScopes": ["read"],
        "disabledTools": ["delete_record"],
        "disabled": False,
    }
    document = parse_config_text(json.dumps({"mcpServers": {"demo": entry}}))
    assert document.servers["demo"]["transport"] == "http"


def test_editor_managed_stdio_server_can_omit_optional_type() -> None:
    document = parse_config_text(json.dumps({"servers": {"demo": {"command": "python"}}}))
    assert document.servers["demo"]["command"] == "python"


def test_editor_managed_remote_server_can_omit_optional_type() -> None:
    document = parse_config_text(
        json.dumps({"servers": {"demo": {"url": "https://example.test/mcp"}}})
    )
    assert document.servers["demo"]["url"] == "https://example.test/mcp"


def test_parses_vscode_root_inputs_and_sandbox_rules() -> None:
    payload = {
        "servers": {"demo": {"type": "stdio", "command": "python"}},
        "inputs": [
            {
                "type": "promptString",
                "id": "token",
                "description": "API token",
                "password": True,
            },
            {
                "type": "pickString",
                "id": "environment",
                "description": "Environment",
                "options": [
                    "dev",
                    {"label": "Production", "value": "prod"},
                ],
                "default": "dev",
            },
            {
                "type": "command",
                "id": "account",
                "command": "extension.getAccount",
                "args": {"x": 1},
            },
        ],
        "sandbox": {
            "filesystem": {"denyRead": ["${userHome}/.ssh"]},
            "network": {"deniedDomains": ["example.org"]},
        },
    }
    document = parse_config_text(json.dumps(payload))
    assert [item["id"] for item in document.inputs] == [
        "token",
        "environment",
        "account",
    ]
    assert document.sandbox == payload["sandbox"]


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ({"servers": {}, "inputs": {}}, "inputs"),
        (
            {"servers": {}, "inputs": [{"type": "promptString", "id": "x"}]},
            "description",
        ),
        (
            {
                "servers": {},
                "inputs": [
                    {"type": "promptString", "id": "x", "description": "A"},
                    {"type": "command", "id": "x", "command": "a"},
                ],
            },
            "unique",
        ),
        (
            {
                "servers": {},
                "inputs": [
                    {
                        "type": "pickString",
                        "id": "x",
                        "description": "A",
                        "options": [1],
                    }
                ],
            },
            "options",
        ),
        (
            {"servers": {}, "sandbox": {"filesystem": {"allowWrite": ["/tmp"]}}},
            "allowWrite",
        ),
        (
            {"servers": {}, "sandbox": {"network": {"allowedDomains": ["example.org"]}}},
            "allowedDomains",
        ),
    ],
)
def test_rejects_malformed_vscode_root_options(
    payload: dict[str, object],
    message: str,
) -> None:
    with pytest.raises(ConfigParseError, match=message):
        parse_config_text(json.dumps(payload))


def test_rejects_editor_only_root_options_in_portable_format() -> None:
    payload = {
        "mcpServers": {"demo": {"command": "python"}},
        "inputs": [],
    }
    with pytest.raises(ConfigParseError, match="editor-only"):
        parse_config_text(json.dumps(payload))


def test_server_sandbox_accepts_allow_rules() -> None:
    payload = {
        "servers": {
            "demo": {
                "type": "stdio",
                "command": "python",
                "sandboxEnabled": True,
                "sandbox": {
                    "filesystem": {"allowWrite": ["${workspaceFolder}"]},
                    "network": {"allowedDomains": ["api.example.org"]},
                },
            }
        }
    }
    document = parse_config_text(json.dumps(payload))
    assert document.servers["demo"]["sandbox"]["filesystem"]["allowWrite"] == ["${workspaceFolder}"]


def test_vscode_dev_watch_and_debug_options_are_validated() -> None:
    payload = {
        "servers": {
            "node": {
                "type": "stdio",
                "command": "node",
                "dev": {"watch": ["src/**/*.js", "build/**/*.js"], "debug": {"type": "node"}},
            },
            "python": {
                "type": "stdio",
                "command": "python",
                "dev": {
                    "watch": "**/*.py",
                    "debug": {"type": "debugpy", "debugpyPath": "/opt/debugpy"},
                },
            },
            "remote": {
                "type": "http",
                "url": "https://example.test/mcp",
                "dev": {"watch": ["src/**/*.ts"]},
            },
        }
    }
    document = parse_config_text(json.dumps(payload))
    assert document.servers["node"]["dev"]["debug"]["type"] == "node"
    assert document.servers["python"]["dev"]["debug"]["debugpyPath"] == "/opt/debugpy"


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ({"command": "python", "dev": []}, "dev"),
        ({"command": "python", "dev": {"watch": 42}}, "dev.watch"),
        ({"command": "python", "dev": {"watch": ["src", 3]}}, "dev.watch"),
        ({"command": "python", "dev": {"debug": True}}, "dev.debug"),
        ({"command": "python", "dev": {"debug": {"type": "python"}}}, "dev.debug.type"),
        (
            {"command": "python", "dev": {"debug": {"type": "node", "debugpyPath": "/tmp/dbg"}}},
            "dev.debug",
        ),
        (
            {
                "type": "http",
                "url": "https://example.test/mcp",
                "dev": {"debug": {"type": "node"}},
            },
            "dev.debug",
        ),
        (
            {"type": "http", "url": "https://example.test/mcp", "sandboxEnabled": True},
            "sandboxEnabled",
        ),
        (
            {
                "type": "http",
                "url": "https://example.test/mcp",
                "sandbox": {"filesystem": {"denyRead": ["/private"]}},
            },
            "sandbox",
        ),
    ],
)
def test_rejects_malformed_vscode_dev_and_server_sandbox_options(
    entry: dict[str, object],
    message: str,
) -> None:
    with pytest.raises(ConfigParseError, match=message):
        parse_config_text(json.dumps({"servers": {"demo": entry}}))


@pytest.mark.parametrize("debug_type", [[], {}, None, 1])
def test_vscode_dev_debug_type_rejects_non_string_values(debug_type: object) -> None:
    payload = {
        "servers": {
            "demo": {
                "command": "python",
                "dev": {"debug": {"type": debug_type}},
            }
        }
    }
    with pytest.raises(ConfigParseError, match="dev.debug.type"):
        parse_config_text(json.dumps(payload))


def test_vscode_stdio_sandbox_accepts_omitted_transport_type() -> None:
    payload = {
        "servers": {
            "demo": {
                "command": "python",
                "sandboxEnabled": True,
                "sandbox": {"filesystem": {"denyRead": ["/private"]}},
            }
        }
    }
    document = parse_config_text(json.dumps(payload))
    assert document.servers["demo"]["sandboxEnabled"] is True


def test_vscode_dev_watch_accepts_empty_schema_valid_values() -> None:
    payload = {
        "servers": {
            "empty_string": {"command": "python", "dev": {"watch": ""}},
            "empty_array": {"command": "python", "dev": {"watch": []}},
        }
    }
    document = parse_config_text(json.dumps(payload))
    assert document.servers["empty_array"]["dev"]["watch"] == []


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        (
            {"type": "http", "url": "https://example.test/mcp", "sandboxEnabled": False},
            "sandboxEnabled",
        ),
        ({"command": "python", "oauth": {"clientId": "client"}}, "oauth"),
        ({"type": "http", "url": "https://example.test/mcp", "oauth": {}}, "oauth"),
        (
            {
                "type": "http",
                "url": "https://example.test/mcp",
                "oauth": {"clientId": "client", "unexpected": True},
            },
            "oauth",
        ),
        (
            {
                "command": "python",
                "dev": {"debug": {"type": "debugpy", "unexpected": True}},
            },
            "dev.debug",
        ),
    ],
)
def test_rejects_vscode_fields_outside_the_pinned_schema(
    entry: dict[str, object],
    message: str,
) -> None:
    with pytest.raises(ConfigParseError, match=message):
        parse_config_text(json.dumps({"servers": {"demo": entry}}))


def test_vscode_remote_oauth_accepts_enterprise_managed_option() -> None:
    payload = {
        "servers": {
            "remote": {
                "type": "http",
                "url": "https://example.test/mcp",
                "oauth": {"enterpriseManaged": True},
            }
        }
    }
    document = parse_config_text(json.dumps(payload))
    assert document.servers["remote"]["oauth"]["enterpriseManaged"] is True


def test_vscode_pick_string_accepts_value_only_option_objects() -> None:
    payload = {
        "servers": {},
        "inputs": [
            {
                "type": "pickString",
                "id": "environment",
                "description": "Environment",
                "options": [{"value": "production"}],
            }
        ],
    }
    document = parse_config_text(json.dumps(payload))
    assert document.inputs[0]["options"] == [{"value": "production"}]


@pytest.mark.parametrize(
    ("item", "message"),
    [
        (
            {
                "type": "pickString",
                "id": "env",
                "description": "Environment",
                "options": [{"label": "Production"}],
            },
            "options",
        ),
        (
            {
                "type": "pickString",
                "id": "env",
                "description": "Environment",
                "options": [{"value": "prod", "other": "extra"}],
            },
            "options",
        ),
        (
            {
                "type": "promptString",
                "id": "token",
                "description": "Token",
                "password": True,
                "unexpected": True,
            },
            "unsupported properties",
        ),
        ({"type": [], "id": "x"}, "unsupported type"),
    ],
)
def test_rejects_vscode_input_properties_outside_pinned_schema(
    item: dict[str, object],
    message: str,
) -> None:
    with pytest.raises(ConfigParseError, match=message):
        parse_config_text(json.dumps({"servers": {}, "inputs": [item]}))


def test_vscode_runtime_schema_snapshot_matches_parser_profile() -> None:
    schema_path = Path(__file__).parents[1] / "schemas" / "vscode-mcp-runtime-subset.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    document = parse_config_text(json.dumps({"servers": {}}))
    assert schema["x-source-revision"] == document.profile_revision
    assert schema["x-source-schema-id"] == "vscode://schemas/mcp"
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"


def test_http_header_secret_values_are_redacted() -> None:
    secret = "Bearer do-not-leak-this-header-token"
    payload = {
        "mcpServers": {
            "remote": {
                "url": "https://example.test/mcp",
                "headers": {"Authorization": secret, "X-API-Key": "private-api-key"},
            }
        }
    }
    rendered = scan_document(parse_config_text(json.dumps(payload))).model_dump_json()
    assert "MCP-CFG-005" in rendered
    assert "Authorization" in rendered
    assert "X-API-Key" in rendered
    assert secret not in rendered
    assert "private-api-key" not in rendered


@pytest.mark.parametrize(
    "header",
    [
        "API-Token",
        "API_Token",
        "X-API-Token",
        "X_API_TOKEN",
        "X-API-Secret",
        "X_API_SECRET",
        "X-Auth-Key",
        "X_Auth_Key",
        "X-Amz-Security-Token",
        "X_Amz_Security_Token",
        "Ocp-Apim-Subscription-Key",
        "Ocp_Apim_Subscription_Key",
        "X-Subscription-Key",
        "X_Subscription_Key",
        "Subscription-Key",
        "Subscription_Key",
        "X-Goog-Api-Key",
        "X_Goog_Api_Key",
        "X-RapidAPI-Key",
        "X_RapidAPI_Key",
        "X-API-Key",
        "X_API_KEY",
        "X-Auth-Token",
        "X_Auth_Token",
        "X-Access-Token",
        "X_Access_Token",
        "Proxy-Authorization",
        "Proxy_Authorization",
        "Set-Cookie",
        "Set_Cookie",
        "API-Key",
        "API_Key",
    ],
)
def test_additional_credential_header_spellings_are_redacted(header: str) -> None:
    secret = "additional-header-secret-must-not-leak"
    payload = {
        "mcpServers": {
            "remote": {
                "url": "https://example.test/mcp",
                "headers": {header: secret},
            }
        }
    }
    result = scan_document(parse_config_text(json.dumps(payload)))
    rendered_reports = (
        result.model_dump_json(),
        to_csv(result),
        json.dumps(to_sarif(result)),
        to_html(result),
    )

    assert "MCP-CFG-005" in result.model_dump_json()
    assert header in result.model_dump_json()
    assert all(secret not in report for report in rendered_reports)


@pytest.mark.parametrize(
    "placeholder",
    [
        "${TOKEN}",
        "${input:api-token}",
        "${env:API_KEY}",
        "Bearer ${TOKEN}",
        "$API_TOKEN",
        "$env:TOKEN",
    ],
)
def test_http_header_secret_placeholders_are_not_reported(placeholder: str) -> None:
    payload = {
        "mcpServers": {
            "remote": {
                "url": "https://example.test/mcp",
                "headers": {"Authorization": placeholder},
            }
        }
    }
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-005" not in {item.rule_id for item in findings}


def test_non_sensitive_http_headers_are_not_reported() -> None:
    payload = {
        "mcpServers": {
            "remote": {
                "url": "https://example.test/mcp",
                "headers": {"Accept": "application/json", "Content-Type": "application/json"},
            }
        }
    }
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-005" not in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://192.168.1.10/mcp",
        "https://10.0.0.12/mcp",
        "https://[fd00::1]/mcp",
        "https://169.254.169.254/mcp",
    ],
)
def test_flags_private_or_link_local_ip_endpoints(endpoint: str) -> None:
    payload = {"mcpServers": {"remote": {"url": endpoint}}}
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-006" in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://example.com/mcp",
        "http://127.0.0.1:8000/mcp",
        "http://[::1]:8000/mcp",
        "https://internal.example.test/mcp",
        "https://192.0.2.1/mcp",
        "https://198.51.100.1/mcp",
        "https://203.0.113.1/mcp",
        "https://[2001:db8::1]/mcp",
        "https://100.64.0.1/mcp",
    ],
)
def test_does_not_flag_public_loopback_or_unresolved_dns_names_as_private_ip(
    endpoint: str,
) -> None:
    payload = {"mcpServers": {"remote": {"url": endpoint}}}
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-006" not in {item.rule_id for item in findings}


def test_devin_oauth_client_secret_is_reported_without_exposing_value() -> None:
    secret = "oauth-secret-must-never-appear"
    payload = {
        "mcpServers": {
            "demo": {
                "url": "https://example.test/mcp",
                "oauthClientId": "example-client",
                "oauthClientSecret": secret,
            }
        }
    }

    result = scan_document(parse_config_text(json.dumps(payload)))
    rendered = result.model_dump_json()

    assert "MCP-CFG-007" in rendered
    assert "oauthClientSecret" in rendered
    assert "https://docs.devin.ai/cli/extensibility/mcp/configuration" in rendered
    assert secret not in rendered

    reports = (
        rendered,
        to_csv(result),
        json.dumps(to_sarif(result)),
        to_html(result),
    )
    assert all(secret not in report for report in reports)


@pytest.mark.parametrize(
    "placeholder",
    [
        "${OAUTH_SECRET}",
        "${env:OAUTH_SECRET}",
        "${input:oauth-secret}",
        "$OAUTH_SECRET",
        "$env:OAUTH_SECRET",
        "%OAUTH_SECRET%",
        "${file:/run/secrets/mcp-client-secret}",
    ],
)
def test_oauth_client_secret_placeholders_are_not_reported(placeholder: str) -> None:
    payload = {
        "mcpServers": {
            "demo": {
                "url": "https://example.test/mcp",
                "oauthClientSecret": placeholder,
            }
        }
    }

    findings = scan_document(parse_config_text(json.dumps(payload))).findings

    assert "MCP-CFG-007" not in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    ("args", "expected_option"),
    [
        (["--api-key", "argument-secret-must-not-leak"], "--api-key"),
        (["--api-key", "-argument-secret-must-not-leak"], "--api-key"),
        (["--access_token=argument-secret-must-not-leak"], "--access_token"),
        (["--password", "argument-secret-must-not-leak"], "--password"),
        (["--client-secret=argument-secret-must-not-leak"], "--client-secret"),
        (["--subscription-key", "argument-secret-must-not-leak"], "--subscription-key"),
    ],
)
def test_flags_literal_credentials_in_command_arguments_without_disclosure(
    args: list[str], expected_option: str
) -> None:
    secret = "argument-secret-must-not-leak"
    payload = {"mcpServers": {"demo": {"command": "server", "args": args}}}
    result = scan_document(parse_config_text(json.dumps(payload)))
    reports = (
        result.model_dump_json(),
        to_csv(result),
        json.dumps(to_sarif(result)),
        to_html(result),
    )

    assert "MCP-CFG-009" in result.model_dump_json()
    assert expected_option in result.model_dump_json()
    assert all(secret not in report for report in reports)


@pytest.mark.parametrize(
    "args",
    [
        ["--api-key", "$env:API_KEY"],
        ["--token=${API_TOKEN}"],
        ["--password-file", "/run/secrets/password"],
        ["--mode", "production"],
        ["--api-key="],
        ["--api-key", "--mode", "production"],
    ],
)
def test_does_not_flag_argument_placeholders_or_non_secret_options(args: list[str]) -> None:
    payload = {"mcpServers": {"demo": {"command": "server", "args": args}}}
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-009" not in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    "args",
    [
        ["run", "-e", "API_KEY=docker-secret-must-not-leak", "image"],
        ["run", "--env", "ACCESS_TOKEN=docker-secret-must-not-leak", "image"],
        ["run", "--env=CLIENT_SECRET=docker-secret-must-not-leak", "image"],
        ["run", "-ePASSWORD=docker-secret-must-not-leak", "image"],
        ["run", "-e", "OCP_APIM_SUBSCRIPTION_KEY=docker-secret-must-not-leak", "image"],
    ],
)
def test_flags_literal_docker_environment_credentials_without_disclosure(
    args: list[str],
) -> None:
    secret = "docker-secret-must-not-leak"
    payload = {"mcpServers": {"demo": {"command": "docker", "args": args}}}
    result = scan_document(parse_config_text(json.dumps(payload)))
    reports = (
        result.model_dump_json(),
        to_csv(result),
        json.dumps(to_sarif(result)),
        to_html(result),
    )

    assert "MCP-CFG-010" in result.model_dump_json()
    assert all(secret not in report for report in reports)


@pytest.mark.parametrize(
    "args",
    [
        ["run", "-e", "API_KEY=$env:API_KEY", "image"],
        ["run", "--env=ACCESS_TOKEN=${ACCESS_TOKEN}", "image"],
        ["run", "-e", "APP_MODE=production", "image"],
        ["run", "-e", "API_KEY=", "image"],
    ],
)
def test_does_not_flag_docker_environment_placeholders_or_non_secret_values(
    args: list[str],
) -> None:
    payload = {"mcpServers": {"demo": {"command": "docker", "args": args}}}
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-010" not in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("sh", ["-c", "docker run -e API_KEY=shell-secret-must-not-leak image"]),
        ("bash", ["-c", "exec docker run --env=ACCESS_TOKEN=shell-secret-must-not-leak image"]),
        ("zsh", ["-c", "docker run --env CLIENT_SECRET='shell-secret-must-not-leak' image"]),
    ],
)
def test_flags_docker_credentials_in_supported_shell_command_without_disclosure(
    command: str, args: list[str]
) -> None:
    secret = "shell-secret-must-not-leak"
    payload = {"mcpServers": {"demo": {"command": command, "args": args}}}
    result = scan_document(parse_config_text(json.dumps(payload)))
    reports = (
        result.model_dump_json(),
        to_csv(result),
        json.dumps(to_sarif(result)),
        to_html(result),
    )

    assert "MCP-CFG-010" in result.model_dump_json()
    assert all(secret not in report for report in reports)


def test_does_not_parse_unrelated_shell_command_text_as_docker_invocation() -> None:
    payload = {
        "mcpServers": {
            "demo": {
                "command": "bash",
                "args": ["-c", "echo 'docker run -e API_KEY=not-a-command image'"],
            }
        }
    }
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-010" not in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    "value",
    ["1", "t", "T", "TRUE", "true", "True"],
)
def test_flags_explicitly_enabled_docker_privileged_option(value: str) -> None:
    payload = {
        "mcpServers": {
            "demo": {
                "command": "docker",
                "args": ["run", f"--privileged={value}", "image"],
            }
        }
    }
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-004" in {item.rule_id for item in findings}


@pytest.mark.parametrize("value", ["0", "false", "False", "FALSE"])
def test_does_not_flag_explicitly_disabled_docker_privileged_option(value: str) -> None:
    payload = {
        "mcpServers": {
            "demo": {
                "command": "docker",
                "args": ["run", f"--privileged={value}", "image"],
            }
        }
    }
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-004" not in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("sh", ["-c", "docker run --privileged image"]),
        ("bash", ["-c", "exec docker run --pid=host image"]),
        (
            "zsh",
            [
                "-c",
                "docker run --mount "
                "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock image",
            ],
        ),
    ],
)
def test_flags_risky_docker_access_in_supported_shell_wrappers(
    command: str, args: list[str]
) -> None:
    payload = {"mcpServers": {"demo": {"command": command, "args": args}}}
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-004" in {item.rule_id for item in findings}


def test_does_not_flag_shell_text_with_unexecuted_risky_docker_options() -> None:
    payload = {
        "mcpServers": {
            "demo": {
                "command": "bash",
                "args": ["-c", "echo 'docker run --privileged image'"],
            }
        }
    }
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-004" not in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    "args",
    [
        ["run", "trusted-image", "--privileged"],
        ["run", "trusted-image", "--pid=host"],
        ["run", "trusted-image", "--volume=/var/run/docker.sock:/socket"],
        ["build", "--privileged", "."],
    ],
)
def test_does_not_flag_docker_options_after_image_or_outside_run(args: list[str]) -> None:
    payload = {"mcpServers": {"demo": {"command": "docker", "args": args}}}
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-004" not in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    "args",
    [
        ["run", "--name", "demo", "--privileged", "trusted-image"],
        ["run", "--env", "APP_MODE=production", "--pid=host", "trusted-image"],
        [
            "run",
            "--mount",
            "type=bind,source=/var/run/docker.sock,target=/socket",
            "trusted-image",
        ],
    ],
)
def test_flags_risky_docker_options_before_image_after_value_options(args: list[str]) -> None:
    payload = {"mcpServers": {"demo": {"command": "docker", "args": args}}}
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-004" in {item.rule_id for item in findings}


def test_does_not_flag_docker_env_option_after_image_as_docker_configuration() -> None:
    payload = {
        "mcpServers": {
            "demo": {
                "command": "docker",
                "args": ["run", "trusted-image", "--env", "API_KEY=container-argument"],
            }
        }
    }
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-010" not in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    "args",
    [
        ["run", "--label", "--privileged", "image"],
        ["run", "--label", "--pid=host", "image"],
        ["run", "--label", "--mount", "image"],
    ],
)
def test_does_not_treat_docker_option_values_as_security_flags(args: list[str]) -> None:
    payload = {"mcpServers": {"demo": {"command": "docker", "args": args}}}
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-004" not in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    "args",
    [
        [
            "run",
            "--add-host",
            "host.docker.internal:host-gateway",
            "--privileged",
            "image",
        ],
        ["run", "--ulimit", "nofile=1024:2048", "--pid=host", "image"],
        [
            "run",
            "--mac-address",
            "02:42:ac:11:00:02",
            "--mount",
            "type=bind,source=/var/run/docker.sock,target=/socket",
            "image",
        ],
    ],
)
def test_flags_risky_docker_options_after_additional_value_options(args: list[str]) -> None:
    payload = {"mcpServers": {"demo": {"command": "docker", "args": args}}}
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-004" in {item.rule_id for item in findings}


def test_flags_docker_env_secret_after_add_host_option_without_disclosure() -> None:
    secret = "docker-secret-after-add-host-must-not-leak"
    payload = {
        "mcpServers": {
            "demo": {
                "command": "docker",
                "args": [
                    "run",
                    "--add-host",
                    "host.docker.internal:host-gateway",
                    "--env",
                    f"API_KEY={secret}",
                    "image",
                ],
            }
        }
    }
    result = scan_document(parse_config_text(json.dumps(payload)))
    reports = (
        result.model_dump_json(),
        to_csv(result),
        json.dumps(to_sarif(result)),
        to_html(result),
    )
    assert "MCP-CFG-010" in result.model_dump_json()
    assert all(secret not in report for report in reports)


@pytest.mark.parametrize(
    "args",
    [
        ["--context", "production", "run", "--privileged", "image"],
        ["-H", "unix:///var/run/docker.sock", "run", "--pid=host", "image"],
        [
            "--config=/tmp/docker",
            "--tlsverify",
            "run",
            "--mount",
            "type=bind,source=/var/run/docker.sock,target=/socket",
            "image",
        ],
    ],
)
def test_flags_risky_docker_options_after_global_options(args: list[str]) -> None:
    payload = {"mcpServers": {"demo": {"command": "docker", "args": args}}}
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-004" in {item.rule_id for item in findings}


def test_flags_docker_env_secret_after_global_context_option_without_disclosure() -> None:
    secret = "docker-secret-after-global-context-must-not-leak"
    payload = {
        "mcpServers": {
            "demo": {
                "command": "docker",
                "args": [
                    "--context",
                    "production",
                    "run",
                    "--env",
                    f"API_KEY={secret}",
                    "image",
                ],
            }
        }
    }
    result = scan_document(parse_config_text(json.dumps(payload)))
    reports = (
        result.model_dump_json(),
        to_csv(result),
        json.dumps(to_sarif(result)),
        to_html(result),
    )
    assert "MCP-CFG-010" in result.model_dump_json()
    assert all(secret not in report for report in reports)


def test_does_not_assume_unknown_docker_global_option_is_boolean() -> None:
    payload = {
        "mcpServers": {
            "demo": {
                "command": "docker",
                "args": ["--future-option", "value", "run", "--privileged", "image"],
            }
        }
    }
    findings = scan_document(parse_config_text(json.dumps(payload))).findings
    assert "MCP-CFG-004" not in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://service-user:${MCP_PASSWORD}@example.com/mcp",
        "https://service-user:$env:MCP_PASSWORD@example.com/mcp",
    ],
)
def test_userinfo_secret_placeholders_are_not_reported_as_literals(endpoint: str) -> None:
    findings = scan_document(
        parse_config_text(json.dumps({"mcpServers": {"demo": {"url": endpoint}}}))
    ).findings

    assert "MCP-CFG-008" not in {item.rule_id for item in findings}


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://service-user:url-userinfo-secret-must-not-leak@example.com/mcp",
        "https://service-user:url-userinfo-secret-must-not-leak@example.com/mcp?mode=read",
    ],
)
def test_reports_userinfo_literal_credentials_without_disclosure(endpoint: str) -> None:
    secret = "url-userinfo-secret-must-not-leak"
    result = scan_document(
        parse_config_text(json.dumps({"mcpServers": {"demo": {"url": endpoint}}}))
    )
    reports = (
        result.model_dump_json(),
        to_csv(result),
        json.dumps(to_sarif(result)),
        to_html(result),
    )

    assert "MCP-CFG-008" in result.model_dump_json()
    assert all(secret not in report for report in reports)
