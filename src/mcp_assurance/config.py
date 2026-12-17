"""Safe, bounded parsing for supported MCP JSON and JSONC configuration formats."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from mcp_assurance.config_profiles import get_config_profile

MAX_CONFIG_BYTES = 1_048_576


class ConfigDocument(BaseModel):
    """Normalized MCP configuration document."""

    model_config = ConfigDict(extra="forbid")
    source: str = Field(min_length=1)
    format: str
    profile_id: str
    profile_revision: str
    profile_status: str
    servers: dict[str, dict[str, Any]]
    inputs: list[dict[str, Any]] = Field(default_factory=list)
    sandbox: dict[str, Any] | None = None


class ConfigParseError(ValueError):
    """Raised when a configuration is invalid or unsupported."""


def _strip_jsonc_comments(content: str) -> str:
    """Remove JSONC comments while preserving strings and line positions."""
    output: list[str] = []
    index = 0
    in_string = False
    escaped = False

    while index < len(content):
        char = content[index]
        next_char = content[index + 1] if index + 1 < len(content) else ""

        if in_string:
            output.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue

        if char == '"':
            in_string = True
            output.append(char)
            index += 1
            continue

        if char == "/" and next_char == "/":
            output.extend((" ", " "))
            index += 2
            while index < len(content) and content[index] not in "\r\n":
                output.append(" ")
                index += 1
            continue

        if char == "/" and next_char == "*":
            output.extend((" ", " "))
            index += 2
            while index < len(content):
                if content[index] == "*" and index + 1 < len(content) and content[index + 1] == "/":
                    output.extend((" ", " "))
                    index += 2
                    break
                output.append(content[index] if content[index] in "\r\n" else " ")
                index += 1
            else:
                raise ConfigParseError("Unterminated JSONC block comment.")
            continue

        output.append(char)
        index += 1

    return "".join(output)


def _remove_trailing_commas(content: str) -> str:
    """Remove commas immediately before a closing object or array delimiter."""
    output: list[str] = []
    index = 0
    in_string = False
    escaped = False

    while index < len(content):
        char = content[index]
        if in_string:
            output.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue

        if char == '"':
            in_string = True
            output.append(char)
            index += 1
            continue

        if char == ",":
            lookahead = index + 1
            while lookahead < len(content) and content[lookahead].isspace():
                lookahead += 1
            if lookahead < len(content) and content[lookahead] in "}]":
                index += 1
                continue

        output.append(char)
        index += 1

    return "".join(output)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigParseError("Configuration contains a duplicate JSON property.")
        result[key] = value
    return result


def _reject_non_finite(value: str) -> None:
    raise ConfigParseError(f"Non-standard numeric value '{value}' is not valid JSON.")


def _parse_finite_float(value: str) -> float:
    import math

    try:
        parsed = float(value)
    except ValueError as exc:
        raise ConfigParseError("Invalid JSON number.") from exc
    if not math.isfinite(parsed):
        raise ConfigParseError("Non-finite JSON numbers are not supported.")
    return parsed


def _validate_server_shape(name: str, server: dict[str, Any], config_format: str) -> None:
    """Validate known fields while preserving unknown client-specific extensions."""

    def invalid(field: str, expected: str) -> None:
        raise ConfigParseError(
            f"Server '{name}' has an invalid '{field}' field; expected {expected}."
        )

    transport = server.get("type")
    allowed_types = {"stdio", "http", "sse"}
    if config_format == "copilotBare":
        allowed_types.add("local")
    if "type" in server and (not isinstance(transport, str) or transport not in allowed_types):
        invalid("type", "'stdio', 'http', or 'sse' (or 'local' in Copilot CLI bare format)")

    connection_type = server.get("transport")
    if "transport" in server and (
        not isinstance(connection_type, str) or connection_type not in {"http", "sse"}
    ):
        invalid("transport", "'http' or 'sse'")

    if transport is not None and connection_type is not None and transport != connection_type:
        invalid("type/transport", "matching connection types when both are supplied")

    effective_transport = (
        transport
        or connection_type
        or ("stdio" if "command" in server else "http" if "url" in server else None)
    )
    if effective_transport == "local":
        effective_transport = "stdio"
    has_command = "command" in server
    has_url = "url" in server
    if not has_command and not has_url:
        invalid("command/url", "a command for stdio or a URL for a remote server")
    if has_command and has_url:
        invalid("command/url", "exactly one of command (stdio) or url (remote)")
    if effective_transport == "stdio" and not has_command:
        invalid("command", "a command when type is 'stdio'")
    if effective_transport in {"http", "sse"} and not has_url:
        invalid("url", "a URL when type is 'http' or 'sse'")
    if effective_transport in {"http", "sse"} and has_command:
        invalid("command", "omitted for remote transports")
    if effective_transport == "stdio" and has_url:
        invalid("url", "omitted for the 'stdio' transport")
    if has_command and (not isinstance(server["command"], str) or not server["command"].strip()):
        invalid("command", "a non-empty string")
    if has_url:
        if not isinstance(server["url"], str) or not server["url"].strip():
            invalid("url", "a non-empty absolute HTTP(S) URL")
        from urllib.parse import urlparse

        try:
            parsed_url = urlparse(server["url"])
            hostname = parsed_url.hostname
            username = parsed_url.username
            password = parsed_url.password
        except ValueError:
            invalid("url", "a syntactically valid absolute HTTP(S) URL")
        if (
            parsed_url.scheme not in {"http", "https"}
            or not hostname
            or username is not None
            or password is not None
        ):
            invalid("url", "an absolute HTTP(S) URL without embedded credentials")
        try:
            port = parsed_url.port
        except ValueError:
            invalid("url", "an absolute HTTP(S) URL with a valid port")
        if port is not None and not 1 <= port <= 65535:
            invalid("url", "an absolute HTTP(S) URL with a valid port")

    for field in ("command", "cwd", "url", "envFile", "oauthClientId"):
        if field in server and not isinstance(server[field], str):
            invalid(field, "a string")

    if "args" in server and (
        not isinstance(server["args"], list)
        or any(not isinstance(item, str) for item in server["args"])
    ):
        invalid("args", "an array of strings")

    value = server.get("headers")
    if "headers" in server and (
        not isinstance(value, dict)
        or any(not isinstance(key, str) or not isinstance(item, str) for key, item in value.items())
    ):
        invalid("headers", "an object containing string values")

    if "tools" in server and (
        not isinstance(server["tools"], list)
        or any(not isinstance(item, str) for item in server["tools"])
    ):
        invalid("tools", "an array of strings")

    for field in ("oauthClientSecret", "oauthResource"):
        if field in server and not isinstance(server[field], str):
            invalid(field, "a string")

    for field in ("oauthScopes", "disabledTools"):
        if field in server and (
            not isinstance(server[field], list)
            or any(not isinstance(item, str) for item in server[field])
        ):
            invalid(field, "an array of strings")

    for field in ("disabled",):
        if field in server and not isinstance(server[field], bool):
            invalid(field, "a boolean")

    if "env" in server:
        env = server["env"]
        if not isinstance(env, dict) or any(not isinstance(key, str) for key in env):
            invalid("env", "an object with string keys")
        if config_format in {"mcpServers", "copilotBare"}:
            if any(not isinstance(value, str) for value in env.values()):
                invalid("env", "an object containing string values")
        elif any(
            value is not None and type(value) not in {str, int, float} for value in env.values()
        ):
            invalid("env", "an object containing string, number, or null values")

    if config_format == "servers":
        if "sandboxEnabled" in server and not isinstance(server["sandboxEnabled"], bool):
            invalid("sandboxEnabled", "a boolean")
        if "oauth" in server:
            oauth = server["oauth"]
            if (
                effective_transport not in {"http", "sse"}
                or not isinstance(oauth, dict)
                or not oauth
                or set(oauth) - {"clientId", "enterpriseManaged"}
                or ("clientId" in oauth and not isinstance(oauth["clientId"], str))
                or (
                    "enterpriseManaged" in oauth
                    and not isinstance(oauth["enterpriseManaged"], bool)
                )
            ):
                invalid(
                    "oauth",
                    "a non-empty remote-server object with string clientId "
                    "and boolean enterpriseManaged",
                )
        if "sandboxEnabled" in server and effective_transport != "stdio":
            invalid("sandboxEnabled", "a boolean used only for stdio servers")
        if "sandbox" in server:
            if effective_transport != "stdio":
                invalid("sandbox", "a server-level sandbox only for stdio servers")
            try:
                _validate_sandbox(server["sandbox"], server_scope=True)
            except ConfigParseError as exc:
                invalid("sandbox", str(exc))
        if "dev" in server:
            dev = server["dev"]
            if not isinstance(dev, dict):
                invalid("dev", "an object")
            if "watch" in dev:
                watch = dev["watch"]
                if not isinstance(watch, (str, list)) or (
                    isinstance(watch, list) and any(not isinstance(item, str) for item in watch)
                ):
                    invalid("dev.watch", "a glob string or an array of glob strings")
            if "debug" in dev:
                debug = dev["debug"]
                if not isinstance(debug, dict):
                    invalid("dev.debug", "an object")
                debug_type = debug.get("type")
                if not isinstance(debug_type, str) or debug_type not in {"node", "debugpy"}:
                    invalid("dev.debug.type", "'node' or 'debugpy'")
                allowed_debug_fields = {"type"}
                if debug_type == "debugpy":
                    allowed_debug_fields.add("debugpyPath")
                if set(debug) - allowed_debug_fields:
                    invalid("dev.debug", "only documented debugger properties")
                if "debugpyPath" in debug and not isinstance(debug["debugpyPath"], str):
                    invalid("dev.debug.debugpyPath", "a string used with type 'debugpy'")
                if effective_transport != "stdio":
                    invalid("dev.debug", "debug configuration only for stdio servers")


def _validate_string_list(value: Any, field: str, *, allow_objects: bool = False) -> None:
    if not isinstance(value, list):
        raise ConfigParseError(f"VS Code '{field}' must be an array.")
    for item in value:
        if isinstance(item, str):
            continue
        if (
            allow_objects
            and isinstance(item, dict)
            and "value" in item
            and set(item) <= {"label", "value"}
            and isinstance(item["value"], str)
            and ("label" not in item or isinstance(item["label"], str))
        ):
            continue
        raise ConfigParseError(f"VS Code '{field}' contains an invalid item.")


def _validate_sandbox(value: Any, *, server_scope: bool) -> None:
    if not isinstance(value, dict):
        raise ConfigParseError("VS Code 'sandbox' must be an object.")
    filesystem = {"denyRead", "denyWrite"}
    network = {"deniedDomains"}
    if server_scope:
        filesystem.add("allowWrite")
        network.add("allowedDomains")
    for section, allowed in (("filesystem", filesystem), ("network", network)):
        if section not in value:
            continue
        rules = value[section]
        if not isinstance(rules, dict):
            raise ConfigParseError(f"VS Code sandbox '{section}' must be an object.")
        for field, entries in rules.items():
            if field not in allowed:
                raise ConfigParseError(
                    f"VS Code sandbox '{section}.{field}' is invalid in this scope."
                )
            _validate_string_list(entries, f"sandbox.{section}.{field}")
    if set(value) - {"filesystem", "network"}:
        raise ConfigParseError("VS Code sandbox contains an unsupported section.")


def _validate_vscode_inputs(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise ConfigParseError("VS Code 'inputs' must be an array.")
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, dict):
            raise ConfigParseError("Each VS Code input must be an object.")
        input_id, input_type = item.get("id"), item.get("type")
        if not isinstance(input_id, str) or not input_id.strip():
            raise ConfigParseError("Each VS Code input requires a non-empty id.")
        if input_id in seen:
            raise ConfigParseError("VS Code input ids must be unique.")
        seen.add(input_id)
        if not isinstance(input_type, str) or input_type not in {
            "promptString",
            "pickString",
            "command",
        }:
            raise ConfigParseError(f"VS Code input '{input_id}' has an unsupported type.")
        allowed_fields = {
            "promptString": {"id", "type", "description", "default", "password"},
            "pickString": {"id", "type", "description", "default", "options"},
            "command": {"id", "type", "command", "args"},
        }[input_type]
        if set(item) - allowed_fields:
            raise ConfigParseError(f"VS Code input '{input_id}' has unsupported properties.")
        if input_type in {"promptString", "pickString"} and not isinstance(
            item.get("description"), str
        ):
            raise ConfigParseError(f"VS Code input '{input_id}' requires a description.")
        if input_type == "promptString":
            if "default" in item and not isinstance(item["default"], str):
                raise ConfigParseError("VS Code promptString default must be a string.")
            if "password" in item and not isinstance(item["password"], bool):
                raise ConfigParseError("VS Code promptString password must be a boolean.")
        elif input_type == "pickString":
            if "options" not in item:
                raise ConfigParseError(f"VS Code pickString '{input_id}' requires options.")
            _validate_string_list(
                item["options"],
                f"inputs.{input_id}.options",
                allow_objects=True,
            )
            if "default" in item and not isinstance(item["default"], str):
                raise ConfigParseError("VS Code pickString default must be a string.")
        else:
            if not isinstance(item.get("command"), str) or not item["command"].strip():
                raise ConfigParseError(f"VS Code command input '{input_id}' requires command.")
            if "args" in item and not isinstance(item["args"], (str, list, dict)):
                raise ConfigParseError(
                    "VS Code command input args must be a string, array, or object."
                )
    return value


def _validate_vscode_root(
    payload: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    inputs = _validate_vscode_inputs(payload["inputs"]) if "inputs" in payload else []
    sandbox = payload.get("sandbox")
    if sandbox is not None:
        _validate_sandbox(sandbox, server_scope=False)
    return inputs, sandbox


def parse_config_text(content: str, source: str = "<memory>") -> ConfigDocument:
    """Parse JSON or JSONC as data; never resolve variables or execute commands."""
    try:
        content_size = len(content.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ConfigParseError("Configuration contains invalid Unicode text.") from exc
    if content_size > MAX_CONFIG_BYTES:
        raise ConfigParseError(f"Configuration exceeds the {MAX_CONFIG_BYTES}-byte size limit.")

    try:
        normalized = _remove_trailing_commas(_strip_jsonc_comments(content))
        payload = json.loads(
            normalized,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite,
            parse_float=_parse_finite_float,
        )
    except ConfigParseError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        if isinstance(exc, json.JSONDecodeError):
            message = f"Invalid JSON/JSONC at line {exc.lineno}, column {exc.colno}."
        elif isinstance(exc, RecursionError):
            message = "Configuration nesting is too deep to parse safely."
        else:
            message = "Invalid JSON number."
        raise ConfigParseError(message) from exc

    if not isinstance(payload, dict):
        raise ConfigParseError("Configuration root must be a JSON object.")

    has_portable = "mcpServers" in payload
    has_editor = "servers" in payload
    if has_portable and has_editor:
        raise ConfigParseError("Ambiguous configuration: both 'mcpServers' and 'servers' exist.")
    inputs: list[dict[str, Any]] = []
    root_sandbox: dict[str, Any] | None = None
    if has_portable or has_editor:
        key = "mcpServers" if has_portable else "servers"
        raw_servers = payload[key]
        if key == "servers":
            inputs, root_sandbox = _validate_vscode_root(payload)
        elif "inputs" in payload or "sandbox" in payload:
            raise ConfigParseError(
                "VS Code editor-only 'inputs' and root 'sandbox' are not valid in portable format."
            )
    elif payload and all(
        isinstance(value, dict) and ("command" in value or "url" in value)
        for value in payload.values()
    ):
        key = "copilotBare"
        raw_servers = payload
    else:
        raise ConfigParseError(
            "Unsupported configuration: expected 'mcpServers', 'servers', "
            "or a documented Copilot CLI bare server map."
        )
    if not isinstance(raw_servers, dict):
        raise ConfigParseError(f"'{key}' must be a JSON object.")

    servers: dict[str, dict[str, Any]] = {}
    for name, value in raw_servers.items():
        if not isinstance(name, str) or not isinstance(value, dict):
            raise ConfigParseError("Each server must have a string name and an object definition.")
        _validate_server_shape(name, value, key)
        servers[name] = value

    profile = get_config_profile(key)
    return ConfigDocument(
        source=source,
        format=key,
        profile_id=profile.profile_id,
        profile_revision=profile.revision,
        profile_status=profile.status,
        servers=servers,
        inputs=inputs,
        sandbox=root_sandbox,
    )


def load_config(path: Path) -> ConfigDocument:
    """Read one explicitly selected configuration file within a strict size limit."""
    try:
        with path.open("rb") as stream:
            raw_content = stream.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        detail = exc.strerror or "I/O error"
        raise ConfigParseError(f"Cannot access configuration file: {detail}.") from exc

    if len(raw_content) > MAX_CONFIG_BYTES:
        raise ConfigParseError(f"Configuration exceeds the {MAX_CONFIG_BYTES}-byte size limit.")

    try:
        content = raw_content.decode("utf-8")
    except UnicodeError as exc:
        raise ConfigParseError("Configuration must be a readable UTF-8 text file.") from exc

    return parse_config_text(content, str(path))
