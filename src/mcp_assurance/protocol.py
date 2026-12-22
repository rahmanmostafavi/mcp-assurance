"""Offline MCP JSON-RPC transcript validation.

This module validates captured messages only. It never opens a connection,
starts a process, or invokes an MCP tool.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal, TypeGuard
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError

MAX_TRANSCRIPT_BYTES = 2_097_152
MAX_TRANSCRIPT_MESSAGES = 10_000

_REQUEST_METHODS = frozenset(
    {
        "initialize",
        "ping",
        "tools/list",
        "tools/call",
        "resources/list",
        "resources/read",
        "resources/templates/list",
        "resources/subscribe",
        "resources/unsubscribe",
        "prompts/list",
        "prompts/get",
        "completion/complete",
        "logging/setLevel",
        "subscriptions/listen",
        "server/discover",
        "roots/list",
        "sampling/createMessage",
        "elicitation/create",
    }
)


class TranscriptMessage(BaseModel):
    """One captured JSON-RPC message and the direction in which it travelled."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    direction: Literal["client", "server"]
    message: dict[str, Any]


class ProtocolTranscript(BaseModel):
    """Versioned offline transcript envelope."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1]
    messages: tuple[TranscriptMessage, ...] = Field(
        min_length=1,
        max_length=MAX_TRANSCRIPT_MESSAGES,
    )


class ProtocolIssue(BaseModel):
    """A stable, machine-readable protocol validation issue."""

    model_config = ConfigDict(frozen=True)

    message_index: int
    code: str
    message: str


class ProtocolValidationResult(BaseModel):
    """Summary of a deterministic offline transcript validation."""

    model_config = ConfigDict(frozen=True)

    schema_version: Literal[1] = 1
    valid: bool
    messages_checked: int
    checks_run: int
    issues: tuple[ProtocolIssue, ...] = ()


class TranscriptParseError(ValueError):
    """Raised when a transcript file is invalid or exceeds resource limits."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise TranscriptParseError("Transcript contains a duplicate JSON property.")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise TranscriptParseError(f"Non-standard numeric value '{value}' is not valid JSON.")


def load_transcript(path: Path) -> ProtocolTranscript:
    """Load a bounded UTF-8 JSON transcript with duplicate-key rejection."""
    try:
        with path.open("rb") as stream:
            raw_content = stream.read(MAX_TRANSCRIPT_BYTES + 1)
    except OSError as exc:
        raise TranscriptParseError("Transcript must be a readable UTF-8 JSON file.") from exc

    if len(raw_content) > MAX_TRANSCRIPT_BYTES:
        raise TranscriptParseError(
            f"Transcript exceeds the {MAX_TRANSCRIPT_BYTES}-byte size limit."
        )

    try:
        content = raw_content.decode("utf-8")
    except UnicodeError as exc:
        raise TranscriptParseError("Transcript must be a readable UTF-8 JSON file.") from exc

    try:
        payload = json.loads(
            content,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
        return ProtocolTranscript.model_validate(payload)
    except TranscriptParseError:
        raise
    except (json.JSONDecodeError, ValidationError, RecursionError) as exc:
        raise TranscriptParseError(
            "Transcript JSON is invalid or does not match schema version 1."
        ) from exc


def _valid_id(value: Any) -> TypeGuard[str | int | float]:
    if isinstance(value, bool):
        return False
    if isinstance(value, str):
        return True
    if isinstance(value, int):
        return True
    return isinstance(value, float) and math.isfinite(value)


def _id_key(value: str | int | float) -> tuple[str, str | int | float]:
    if isinstance(value, str):
        return ("string", value)
    return ("number", value)


def _is_mapping(value: Any) -> TypeGuard[Mapping[str, Any]]:
    return isinstance(value, Mapping)


def _resource_uri_matches_subscription(subscription_uri: str, updated_uri: str) -> bool:
    """Match an exact resource URI or a hierarchical sub-resource URI."""
    if subscription_uri == updated_uri:
        return True

    try:
        subscription = urlsplit(subscription_uri)
        updated = urlsplit(updated_uri)
    except ValueError:
        return False

    if (
        not subscription.scheme
        or subscription.scheme != updated.scheme
        or subscription.netloc != updated.netloc
        or subscription.query != updated.query
        or subscription.fragment != updated.fragment
        or not subscription.path
    ):
        return False

    parent_path = subscription.path.rstrip("/")
    return bool(parent_path) and updated.path.startswith(f"{parent_path}/")


def _valid_subscription_filter(value: Any) -> bool:
    if not _is_mapping(value):
        return False
    for field in ("toolsListChanged", "promptsListChanged", "resourcesListChanged"):
        if field in value and not isinstance(value.get(field), bool):
            return False
    if "resourceSubscriptions" in value:
        resources = value.get("resourceSubscriptions")
        if (
            not isinstance(resources, list)
            or any(not isinstance(uri, str) or not uri.strip() for uri in resources)
            or len(resources) != len(set(resources))
        ):
            return False
    return True


def _subscription_filter_is_subset(
    requested: Mapping[str, Any],
    acknowledged: Mapping[str, Any],
) -> bool:
    for field in ("toolsListChanged", "promptsListChanged", "resourcesListChanged"):
        if acknowledged.get(field) is True and requested.get(field) is not True:
            return False
    requested_resources = requested.get("resourceSubscriptions", [])
    acknowledged_resources = acknowledged.get("resourceSubscriptions", [])
    if not isinstance(requested_resources, list) or not isinstance(acknowledged_resources, list):
        return False
    return all(uri in requested_resources for uri in acknowledged_resources)


def _valid_resource_content(value: Any) -> bool:
    if not _is_mapping(value):
        return False
    if not isinstance(value.get("uri"), str) or not value.get("uri", "").strip():
        return False
    if "mimeType" in value and not isinstance(value.get("mimeType"), str):
        return False
    has_text = isinstance(value.get("text"), str)
    has_blob = isinstance(value.get("blob"), str)
    return has_text != has_blob


def _valid_prompt_content(value: Any) -> bool:
    if not _is_mapping(value):
        return False
    content_type = value.get("type")
    if content_type == "text":
        return isinstance(value.get("text"), str)
    if content_type == "image" or content_type == "audio":
        return isinstance(value.get("data"), str) and isinstance(value.get("mimeType"), str)
    if content_type == "resource_link":
        return (
            isinstance(value.get("uri"), str)
            and bool(value.get("uri", "").strip())
            and isinstance(value.get("name"), str)
            and bool(value.get("name", "").strip())
        )
    if content_type == "resource":
        return _valid_resource_content(value.get("resource"))
    return False


def _mrtr_base_params(params: Mapping[str, Any]) -> str:
    """Return original request parameters without per-round MRTR envelope fields."""
    base = {
        key: value
        for key, value in params.items()
        if key not in {"_meta", "inputResponses", "requestState"}
    }
    return json.dumps(base, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _valid_mrtr_input_request(value: Any) -> bool:
    if not _is_mapping(value):
        return False
    method = value.get("method")
    params = value.get("params")
    if method == "roots/list":
        return "params" not in value or _is_mapping(params)
    if not _is_mapping(params):
        return False
    if method == "elicitation/create":
        mode = params.get("mode")
        if not isinstance(params.get("message"), str):
            return False
        if mode == "form":
            return _is_mapping(params.get("requestedSchema"))
        if mode == "url":
            return isinstance(params.get("url"), str) and bool(params.get("url", "").strip())
        return False
    if method == "sampling/createMessage":
        max_tokens = params.get("maxTokens")
        return (
            isinstance(params.get("messages"), list)
            and isinstance(max_tokens, int)
            and not isinstance(max_tokens, bool)
        )
    return False


def _valid_mrtr_input_response(method: str, value: Any) -> bool:
    if not _is_mapping(value):
        return False
    if method == "elicitation/create":
        action = value.get("action")
        return (
            isinstance(action, str)
            and action in {"accept", "decline", "cancel"}
            and (action != "accept" or "content" not in value or _is_mapping(value.get("content")))
        )
    if method == "sampling/createMessage":
        content = value.get("content")
        valid_content = _is_mapping(content) or (
            isinstance(content, list) and all(_is_mapping(block) for block in content)
        )
        return (
            isinstance(value.get("role"), str)
            and value.get("role") in {"user", "assistant"}
            and valid_content
            and isinstance(value.get("model"), str)
            and ("stopReason" not in value or isinstance(value.get("stopReason"), str))
        )
    if method == "roots/list":
        roots = value.get("roots")
        return isinstance(roots, list) and all(
            _is_mapping(root)
            and isinstance(root.get("uri"), str)
            and bool(root.get("uri", "").strip())
            and ("name" not in root or isinstance(root.get("name"), str))
            for root in roots
        )
    return False


def validate_transcript(transcript: ProtocolTranscript) -> ProtocolValidationResult:
    """Validate JSON-RPC request/response pairing and the MCP initialization lifecycle."""
    issues: list[ProtocolIssue] = []
    pending: dict[tuple[str, tuple[str, str | int | float]], int] = {}
    matched_requests: dict[int, int] = {}
    checks_run = 0
    pagination_expected: dict[str, str] = {}
    pagination_seen: dict[str, set[str]] = {}
    mrtr_pending: list[
        tuple[
            str,
            str,
            str | None,
            dict[str, str],
            tuple[str, str | int | float],
        ]
    ] = []

    def add_issue(index: int, code: str, message: str) -> None:
        issues.append(ProtocolIssue(message_index=index, code=code, message=message))

    messages = transcript.messages
    checks_run += 1
    first = messages[0]
    is_legacy = first.direction == "client" and first.message.get("method") == "initialize"
    is_stateless = any(
        item.direction == "client"
        and _is_mapping(item.message.get("params"))
        and _is_mapping(item.message["params"].get("_meta"))
        and item.message["params"]["_meta"].get("io.modelcontextprotocol/protocolVersion")
        == "2026-07-28"
        for item in messages
    )

    initialized_response_index: int | None = None
    initialized_notification_index: int | None = None
    legacy_resource_subscriptions_supported = False
    active_resource_subscriptions: set[str] = set()
    stateless_subscription_requests: dict[tuple[str, str | int | float], Mapping[str, Any]] = {}
    stateless_subscription_acknowledgements: dict[
        tuple[str, str | int | float], Mapping[str, Any]
    ] = {}
    if not is_legacy and not is_stateless:
        add_issue(
            0,
            "MCP-LIFECYCLE-001",
            "Transcript must use the legacy initialize flow or declare the stateless "
            "2026-07-28 revision.",
        )

    if is_legacy:
        initialize_id: str | int | float | None = None
        initialize_id_value = first.message.get("id")
        if _valid_id(initialize_id_value):
            initialize_id = initialize_id_value
        if len(messages) < 2:
            add_issue(0, "MCP-INIT-002", "The initialize request has no server response.")
        else:
            response = messages[1]
            response_message = response.message
            if (
                response.direction == "server"
                and response_message.get("id") == initialize_id
                and _is_mapping(response_message.get("result"))
            ):
                initialize_result = response_message["result"]
                server_info = initialize_result.get("serverInfo")
                if not isinstance(initialize_result.get("protocolVersion"), str):
                    add_issue(1, "MCP-INIT-003", "Initialize result must include protocolVersion.")
                if not _is_mapping(initialize_result.get("capabilities")):
                    add_issue(1, "MCP-INIT-004", "Initialize result must include capabilities.")
                else:
                    resource_capabilities = initialize_result["capabilities"].get("resources")
                    legacy_resource_subscriptions_supported = (
                        _is_mapping(resource_capabilities)
                        and resource_capabilities.get("subscribe") is True
                    )
                if (
                    not _is_mapping(server_info)
                    or not isinstance(server_info.get("name"), str)
                    or not isinstance(server_info.get("version"), str)
                ):
                    add_issue(
                        1,
                        "MCP-INIT-005",
                        "Initialize result must include serverInfo name and version.",
                    )
                initialized_response_index = 1
            else:
                add_issue(1, "MCP-INIT-006", "Expected a matching server response to initialize.")

        if initialized_response_index is not None:
            for index in range(initialized_response_index + 1, len(messages)):
                item = messages[index]
                if item.direction == "client" and "method" in item.message:
                    if item.message.get("method") == "notifications/initialized":
                        if "id" in item.message:
                            add_issue(
                                index,
                                "MCP-INIT-007",
                                "notifications/initialized must be a notification without an id.",
                            )
                        else:
                            initialized_notification_index = index
                        break
                    add_issue(
                        index,
                        "MCP-INIT-008",
                        "A client request occurred before notifications/initialized.",
                    )
                    break
            if initialized_notification_index is None and not any(
                issue.code == "MCP-INIT-008" for issue in issues
            ):
                add_issue(
                    initialized_response_index,
                    "MCP-INIT-009",
                    "The client did not send notifications/initialized.",
                )
    for index, item in enumerate(messages):
        checks_run += 1
        message = item.message
        if message.get("jsonrpc") != "2.0":
            add_issue(index, "JSONRPC-001", "Message must declare jsonrpc='2.0'.")

        has_method = "method" in message
        has_result = "result" in message
        has_error = "error" in message

        if is_stateless and item.direction == "client" and has_method:
            if message.get("method") in {"initialize", "notifications/initialized"}:
                add_issue(
                    index,
                    "MCP-STATELESS-001",
                    "The 2026-07-28 stateless lifecycle does not use initialize or "
                    "notifications/initialized.",
                )
            params_value = message.get("params")
            if "id" in message and not _is_mapping(params_value):
                add_issue(
                    index,
                    "MCP-STATELESS-002",
                    "Client requests must include an object params.",
                )
            elif "id" in message and _is_mapping(params_value):
                meta = params_value.get("_meta")
                if not _is_mapping(meta):
                    add_issue(
                        index,
                        "MCP-STATELESS-003",
                        "Client requests must include params._meta.",
                    )
                else:
                    if meta.get("io.modelcontextprotocol/protocolVersion") != "2026-07-28":
                        add_issue(
                            index,
                            "MCP-STATELESS-004",
                            "Request _meta must declare protocolVersion 2026-07-28.",
                        )
                    if not _is_mapping(meta.get("io.modelcontextprotocol/clientCapabilities")):
                        add_issue(
                            index,
                            "MCP-STATELESS-005",
                            "Request _meta must include object clientCapabilities.",
                        )
                    client_info = meta.get("io.modelcontextprotocol/clientInfo")
                    if client_info is not None and (
                        not _is_mapping(client_info)
                        or not isinstance(client_info.get("name"), str)
                        or not isinstance(client_info.get("version"), str)
                    ):
                        add_issue(
                            index,
                            "MCP-STATELESS-006",
                            "Optional clientInfo must include string name and version.",
                        )
        if has_method:
            if has_result or has_error:
                add_issue(
                    index,
                    "JSONRPC-002",
                    "A request or notification cannot contain result or error.",
                )
            method = message.get("method")
            if not isinstance(method, str) or not method:
                add_issue(index, "JSONRPC-003", "Request method must be a non-empty string.")
            elif method in _REQUEST_METHODS and "id" not in message:
                add_issue(
                    index,
                    "MCP-REQUEST-001",
                    f"MCP request method {method!r} must include a JSON-RPC id.",
                )
            params = message.get("params")
            if "params" in message and not isinstance(params, (dict, list)):
                add_issue(index, "JSONRPC-004", "Request params must be an object or array.")
            if item.direction == "client" and method in {
                "tools/list",
                "resources/list",
                "resources/templates/list",
                "prompts/list",
            }:
                if "params" in message and not _is_mapping(params):
                    add_issue(
                        index,
                        "MCP-PAGINATION-002",
                        "List requests must use object params when params are present.",
                    )
                elif (
                    _is_mapping(params)
                    and "cursor" in params
                    and not isinstance(params.get("cursor"), str)
                ):
                    add_issue(
                        index,
                        "MCP-PAGINATION-002",
                        "List request cursor must be a string when present.",
                    )

            if method == "subscriptions/listen" and item.direction != "client":
                add_issue(
                    index,
                    "MCP-SUBSCRIPTIONS-001",
                    "subscriptions/listen must be sent by the client.",
                )

            if item.direction == "client" and method == "subscriptions/listen":
                if not _valid_id(message.get("id")):
                    add_issue(
                        index,
                        "MCP-SUBSCRIPTIONS-018",
                        "subscriptions/listen must include a valid JSON-RPC request id.",
                    )
                if not is_stateless:
                    add_issue(
                        index,
                        "MCP-SUBSCRIPTIONS-001",
                        "subscriptions/listen is supported only in the 2026-07-28 "
                        "stateless profile.",
                    )
                params_value = message.get("params")
                if not _is_mapping(params_value):
                    add_issue(
                        index,
                        "MCP-SUBSCRIPTIONS-002",
                        "subscriptions/listen must include object params.",
                    )
                else:
                    notification_filter = params_value.get("notifications")
                    if not _valid_subscription_filter(notification_filter):
                        add_issue(
                            index,
                            "MCP-SUBSCRIPTIONS-003",
                            "subscriptions/listen notifications must be a valid "
                            "subscription filter.",
                        )
                    request_id_value = message.get("id")
                    if _valid_id(request_id_value) and _is_mapping(notification_filter):
                        stateless_subscription_requests[_id_key(request_id_value)] = (
                            notification_filter
                        )

            if item.direction == "client" and method in {
                "resources/subscribe",
                "resources/unsubscribe",
            }:
                if is_stateless:
                    add_issue(
                        index,
                        "MCP-SUBSCRIPTION-001",
                        f"{method} was removed in the 2026-07-28 stateless revision; "
                        "use subscriptions/listen instead.",
                    )
                params_value = message.get("params")
                uri_value = params_value.get("uri") if _is_mapping(params_value) else None
                if not isinstance(uri_value, str) or not uri_value.strip():
                    add_issue(
                        index,
                        "MCP-SUBSCRIPTION-002",
                        f"{method} must include a non-empty uri string in object params.",
                    )
                elif is_legacy:
                    if not legacy_resource_subscriptions_supported:
                        add_issue(
                            index,
                            "MCP-SUBSCRIPTION-003",
                            f"{method} requires the server to advertise "
                            "capabilities.resources.subscribe=true.",
                        )
                    elif (
                        method == "resources/subscribe"
                        and uri_value in active_resource_subscriptions
                    ):
                        add_issue(
                            index,
                            "MCP-SUBSCRIPTION-004",
                            "Resource URI is already subscribed.",
                        )
                    elif (
                        method == "resources/unsubscribe"
                        and uri_value not in active_resource_subscriptions
                    ):
                        add_issue(
                            index,
                            "MCP-SUBSCRIPTION-005",
                            "Cannot unsubscribe from a resource URI that is not subscribed.",
                        )

            if item.direction == "client" and method in {"resources/read", "prompts/get"}:
                if not _is_mapping(params):
                    issue_code = (
                        "MCP-READ-001" if method == "resources/read" else "MCP-PROMPT-GET-001"
                    )
                    add_issue(index, issue_code, f"{method} must include object params.")
                elif method == "resources/read":
                    uri = params.get("uri")
                    if not isinstance(uri, str) or not uri.strip():
                        add_issue(
                            index,
                            "MCP-READ-001",
                            "resources/read params must include a non-empty uri string.",
                        )
                else:
                    prompt_name = params.get("name")
                    arguments = params.get("arguments")
                    if not isinstance(prompt_name, str) or not prompt_name.strip():
                        add_issue(
                            index,
                            "MCP-PROMPT-GET-001",
                            "prompts/get params must include a non-empty name string.",
                        )
                    if "arguments" in params and (
                        not _is_mapping(arguments)
                        or any(not isinstance(value, str) for value in arguments.values())
                    ):
                        add_issue(
                            index,
                            "MCP-PROMPT-GET-002",
                            "prompts/get arguments must be an object containing only "
                            "string values.",
                        )

            if item.direction == "client" and method == "tools/call":
                if not _is_mapping(params):
                    add_issue(
                        index,
                        "MCP-CALL-001",
                        "tools/call must include object params.",
                    )
                else:
                    tool_name = params.get("name")
                    arguments = params.get("arguments")
                    if not isinstance(tool_name, str) or not tool_name.strip():
                        add_issue(
                            index,
                            "MCP-CALL-002",
                            "tools/call params must include a non-empty name string.",
                        )
                    if "arguments" in params and not _is_mapping(arguments):
                        add_issue(
                            index,
                            "MCP-CALL-003",
                            "tools/call arguments must be an object when present.",
                        )

            if (
                is_stateless
                and item.direction == "client"
                and isinstance(method, str)
                and method in {"tools/call", "resources/read", "prompts/get"}
                and _is_mapping(params)
                and ("inputResponses" in params or "requestState" in params)
            ):
                base_params = _mrtr_base_params(params)
                candidates = [
                    entry
                    for entry in mrtr_pending
                    if entry[0] == method and entry[1] == base_params
                ]
                if len(candidates) > 1 and "requestState" in params:
                    candidates = [
                        entry for entry in candidates if entry[2] == params.get("requestState")
                    ]
                if len(candidates) > 1 and _is_mapping(params.get("inputResponses")):
                    response_keys = set(params["inputResponses"])
                    candidates = [entry for entry in candidates if set(entry[3]) == response_keys]
                if len(candidates) != 1:
                    add_issue(
                        index,
                        "MCP-MRTR-006",
                        "MRTR retry must match exactly one outstanding input_required request.",
                    )
                else:
                    continuation = candidates[0]
                    mrtr_pending.remove(continuation)
                    _, _, expected_state, expected_requests, original_id = continuation
                    retry_id = message.get("id")
                    if not _valid_id(retry_id) or _id_key(retry_id) == original_id:
                        add_issue(
                            index,
                            "MCP-MRTR-007",
                            "MRTR retry must use a different valid JSON-RPC request id.",
                        )
                    if expected_state is None:
                        if "requestState" in params:
                            add_issue(
                                index,
                                "MCP-MRTR-008",
                                "MRTR retry must not include requestState when the server "
                                "omitted it.",
                            )
                    elif params.get("requestState") != expected_state:
                        add_issue(
                            index,
                            "MCP-MRTR-008",
                            "MRTR retry must echo the exact opaque requestState value.",
                        )
                    responses = params.get("inputResponses")
                    if expected_requests:
                        if not _is_mapping(responses):
                            add_issue(
                                index,
                                "MCP-MRTR-009",
                                "MRTR retry must include an inputResponses object.",
                            )
                        else:
                            if set(responses) != set(expected_requests):
                                add_issue(
                                    index,
                                    "MCP-MRTR-010",
                                    "inputResponses keys must exactly match the preceding "
                                    "inputRequests keys.",
                                )
                            for input_response_key, response_method in expected_requests.items():
                                if (
                                    input_response_key in responses
                                    and not _valid_mrtr_input_response(
                                        response_method, responses[input_response_key]
                                    )
                                ):
                                    add_issue(
                                        index,
                                        "MCP-MRTR-011",
                                        f"inputResponses entry {input_response_key!r} has an "
                                        f"invalid shape for {response_method}.",
                                    )
                    elif "inputResponses" in params and (
                        not _is_mapping(responses) or bool(responses)
                    ):
                        add_issue(
                            index,
                            "MCP-MRTR-009",
                            "MRTR retry must not include inputResponses entries when no "
                            "inputRequests were supplied.",
                        )
            if "id" in message:
                request_id = message["id"]
                if not _valid_id(request_id):
                    add_issue(index, "JSONRPC-005", "Request id must be a string or finite number.")
                else:
                    key = (item.direction, _id_key(request_id))
                    if key in pending:
                        add_issue(
                            index,
                            "JSONRPC-006",
                            "Request id is already outstanding in this direction.",
                        )
                    else:
                        pending[key] = index
        else:
            if "id" not in message or not _valid_id(message.get("id")):
                add_issue(index, "JSONRPC-007", "Response must contain a valid request id.")
            if has_result == has_error:
                add_issue(
                    index,
                    "JSONRPC-008",
                    "Response must contain exactly one of result or error.",
                )
            if has_error:
                error = message.get("error")
                if (
                    not _is_mapping(error)
                    or isinstance(error.get("code"), bool)
                    or not isinstance(error.get("code"), int)
                    or not isinstance(error.get("message"), str)
                ):
                    add_issue(
                        index,
                        "JSONRPC-009",
                        "Error response must contain integer code and string message.",
                    )
            response_id = message.get("id")
            if _valid_id(response_id):
                opposite = "server" if item.direction == "client" else "client"
                response_key: tuple[str, tuple[str, str | int | float]] = (
                    opposite,
                    _id_key(response_id),
                )
                if response_key not in pending:
                    add_issue(
                        index,
                        "JSONRPC-010",
                        "Response id does not match an outstanding request.",
                    )
                else:
                    matched_requests[index] = pending.pop(response_key)

        if (
            item.direction == "client"
            and has_method
            and isinstance(method, str)
            and method
            in {
                "tools/list",
                "tools/call",
                "resources/list",
                "resources/templates/list",
                "prompts/list",
                "resources/read",
                "prompts/get",
                "resources/subscribe",
                "resources/unsubscribe",
            }
            and is_legacy
            and (initialized_notification_index is None or index < initialized_notification_index)
        ):
            add_issue(
                index,
                "MCP-LIFECYCLE-001",
                f"{method} was requested before initialization completed.",
            )

        if (
            is_stateless
            and message.get("method")
            in {
                "notifications/tools/list_changed",
                "notifications/prompts/list_changed",
                "notifications/resources/list_changed",
            }
            and item.direction != "server"
        ):
            add_issue(
                index,
                "MCP-SUBSCRIPTIONS-017",
                "Stateless subscription notifications must be sent by the server.",
            )

        if (
            message.get("method") == "notifications/subscriptions/acknowledged"
            and item.direction != "server"
        ):
            add_issue(
                index,
                "MCP-SUBSCRIPTIONS-004",
                "Subscription acknowledgements must be sent by the server.",
            )

        if item.direction == "server" and message.get("method") == (
            "notifications/subscriptions/acknowledged"
        ):
            params_value = message.get("params")
            metadata = params_value.get("_meta") if _is_mapping(params_value) else None
            subscription_id = (
                metadata.get("io.modelcontextprotocol/subscriptionId")
                if _is_mapping(metadata)
                else None
            )
            notification_filter = (
                params_value.get("notifications") if _is_mapping(params_value) else None
            )
            if "id" in message:
                add_issue(
                    index,
                    "MCP-SUBSCRIPTIONS-004",
                    "Subscription acknowledgements must be notifications without a JSON-RPC id.",
                )
            if not _valid_id(subscription_id):
                add_issue(
                    index,
                    "MCP-SUBSCRIPTIONS-005",
                    "Subscription acknowledgement must include a valid subscriptionId.",
                )
            else:
                subscription_id_key = _id_key(subscription_id)
                requested_filter = stateless_subscription_requests.get(subscription_id_key)
                if requested_filter is None:
                    add_issue(
                        index,
                        "MCP-SUBSCRIPTIONS-006",
                        "Subscription acknowledgement does not match a preceding listen request.",
                    )
                elif subscription_id_key in stateless_subscription_acknowledgements:
                    add_issue(
                        index,
                        "MCP-SUBSCRIPTIONS-007",
                        "Subscription received more than one acknowledgement.",
                    )
                elif not _is_mapping(notification_filter) or not _valid_subscription_filter(
                    notification_filter
                ):
                    add_issue(
                        index,
                        "MCP-SUBSCRIPTIONS-008",
                        "Subscription acknowledgement must include a valid notifications filter.",
                    )
                elif not _subscription_filter_is_subset(requested_filter, notification_filter):
                    add_issue(
                        index,
                        "MCP-SUBSCRIPTIONS-009",
                        "Acknowledged notification filters must be a subset of "
                        "the requested filter.",
                    )
                else:
                    stateless_subscription_acknowledgements[subscription_id_key] = (
                        notification_filter
                    )

        if (
            is_stateless
            and item.direction == "server"
            and has_method
            and message.get("method") != "notifications/subscriptions/acknowledged"
        ):
            params_value = message.get("params")
            metadata = params_value.get("_meta") if _is_mapping(params_value) else None
            subscription_id = (
                metadata.get("io.modelcontextprotocol/subscriptionId")
                if _is_mapping(metadata)
                else None
            )
            method_value = message.get("method")
            notification_filters = {
                "notifications/tools/list_changed": "toolsListChanged",
                "notifications/prompts/list_changed": "promptsListChanged",
                "notifications/resources/list_changed": "resourcesListChanged",
                "notifications/resources/updated": "resourceSubscriptions",
            }
            if method_value in notification_filters and not _valid_id(subscription_id):
                add_issue(
                    index,
                    "MCP-SUBSCRIPTIONS-010",
                    f"{method_value} must include a valid subscriptionId in params._meta.",
                )
            if _valid_id(subscription_id):
                if "id" in message:
                    add_issue(
                        index,
                        "MCP-SUBSCRIPTIONS-016",
                        "Subscription stream notifications must not include a JSON-RPC id.",
                    )
                subscription_id_key = _id_key(subscription_id)
                acknowledged_filter = stateless_subscription_acknowledgements.get(
                    subscription_id_key
                )
                if acknowledged_filter is None:
                    add_issue(
                        index,
                        "MCP-SUBSCRIPTIONS-011",
                        "A subscription notification arrived before its acknowledgement.",
                    )
                elif method_value in notification_filters:
                    filter_field = notification_filters[method_value]
                    if filter_field == "resourceSubscriptions":
                        uri_value = params_value.get("uri") if _is_mapping(params_value) else None
                        accepted_uris = acknowledged_filter.get("resourceSubscriptions", [])
                        if (
                            not isinstance(uri_value, str)
                            or not uri_value.strip()
                            or not isinstance(accepted_uris, list)
                            or not any(
                                isinstance(subscription_uri, str)
                                and _resource_uri_matches_subscription(subscription_uri, uri_value)
                                for subscription_uri in accepted_uris
                            )
                        ):
                            add_issue(
                                index,
                                "MCP-SUBSCRIPTIONS-012",
                                "Resource update notification is outside the acknowledged "
                                "resourceSubscriptions filter.",
                            )
                    elif acknowledged_filter.get(filter_field) is not True:
                        add_issue(
                            index,
                            "MCP-SUBSCRIPTIONS-013",
                            f"{method_value} was not enabled in the acknowledged filter.",
                        )

        if message.get("method") == "notifications/resources/updated":
            params_value = message.get("params")
            uri_value = params_value.get("uri") if _is_mapping(params_value) else None
            if item.direction != "server":
                add_issue(
                    index,
                    "MCP-SUBSCRIPTION-006",
                    "notifications/resources/updated must be sent by the server.",
                )
            if "id" in message:
                add_issue(
                    index,
                    "MCP-SUBSCRIPTION-007",
                    "notifications/resources/updated must not include a JSON-RPC id.",
                )
            if not isinstance(uri_value, str) or not uri_value.strip():
                add_issue(
                    index,
                    "MCP-SUBSCRIPTION-002",
                    "notifications/resources/updated must include a non-empty uri string.",
                )
            elif not is_stateless and not any(
                _resource_uri_matches_subscription(subscription_uri, uri_value)
                for subscription_uri in active_resource_subscriptions
            ):
                add_issue(
                    index,
                    "MCP-SUBSCRIPTION-008",
                    "Resource update notification has no preceding active subscription.",
                )

        if item.direction == "server" and message.get("method") == "notifications/message":
            params = message.get("params")
            if not _is_mapping(params) or not isinstance(params.get("level"), str):
                add_issue(
                    index,
                    "MCP-NOTIFY-001",
                    "notifications/message must include a string level.",
                )

        if is_stateless and item.direction == "server" and has_result:
            result_value = message.get("result")
            if (
                not _is_mapping(result_value)
                or not isinstance(result_value.get("resultType"), str)
                or result_value.get("resultType") not in {"complete", "input_required"}
            ):
                add_issue(
                    index,
                    "MCP-STATELESS-007",
                    "Successful 2026-07-28 results must declare resultType "
                    "complete or input_required.",
                )

        if item.direction == "server" and "result" in message:
            request_index = matched_requests.get(index)
            if request_index is not None:
                request_method = messages[request_index].message.get("method")
                request_message = messages[request_index].message
                request_params = request_message.get("params")
                result = message.get("result")

                if request_method == "subscriptions/listen":
                    request_id_value = request_message.get("id")
                    result_subscription_id_key = (
                        _id_key(request_id_value) if _valid_id(request_id_value) else None
                    )
                    result_metadata = result.get("_meta") if _is_mapping(result) else None
                    result_subscription_id = (
                        result_metadata.get("io.modelcontextprotocol/subscriptionId")
                        if _is_mapping(result_metadata)
                        else None
                    )
                    if not is_stateless:
                        add_issue(
                            index,
                            "MCP-SUBSCRIPTIONS-001",
                            "subscriptions/listen is supported only in the 2026-07-28 "
                            "stateless profile.",
                        )
                    if (
                        result_subscription_id_key is None
                        or result_subscription_id != request_id_value
                    ):
                        add_issue(
                            index,
                            "MCP-SUBSCRIPTIONS-014",
                            "A completed subscriptions/listen result must echo its request id "
                            "in _meta.subscriptionId.",
                        )
                    if (
                        result_subscription_id_key is not None
                        and result_subscription_id_key
                        not in stateless_subscription_acknowledgements
                    ):
                        add_issue(
                            index,
                            "MCP-SUBSCRIPTIONS-015",
                            "A subscriptions/listen stream ended without a preceding "
                            "acknowledgement.",
                        )

                if request_method in {"resources/subscribe", "resources/unsubscribe"}:
                    subscription_uri = (
                        request_params.get("uri") if _is_mapping(request_params) else None
                    )
                    if not _is_mapping(result):
                        add_issue(
                            index,
                            "MCP-SUBSCRIPTION-009",
                            f"{request_method} result must be an object.",
                        )
                    elif (
                        is_legacy
                        and isinstance(subscription_uri, str)
                        and subscription_uri.strip()
                        and legacy_resource_subscriptions_supported
                    ):
                        if request_method == "resources/subscribe":
                            active_resource_subscriptions.add(subscription_uri)
                        else:
                            active_resource_subscriptions.discard(subscription_uri)

                if (
                    is_stateless
                    and isinstance(request_method, str)
                    and _is_mapping(result)
                    and result.get("resultType") == "input_required"
                ):
                    if request_method not in {"tools/call", "resources/read", "prompts/get"}:
                        add_issue(
                            index,
                            "MCP-MRTR-001",
                            "input_required is supported only for tools/call, resources/read, "
                            "and prompts/get.",
                        )
                    input_requests = result.get("inputRequests")
                    request_state = result.get("requestState")
                    if "inputRequests" not in result and "requestState" not in result:
                        add_issue(
                            index,
                            "MCP-MRTR-002",
                            "input_required must include inputRequests or requestState.",
                        )
                    request_methods: dict[str, str] = {}
                    if "inputRequests" in result:
                        if not _is_mapping(input_requests):
                            add_issue(
                                index,
                                "MCP-MRTR-003",
                                "input_required inputRequests must be an object.",
                            )
                        else:
                            client_params = messages[request_index].message.get("params")
                            client_meta = (
                                client_params.get("_meta") if _is_mapping(client_params) else None
                            )
                            client_capabilities = (
                                client_meta.get("io.modelcontextprotocol/clientCapabilities")
                                if _is_mapping(client_meta)
                                else None
                            )
                            for request_key, input_request in input_requests.items():
                                if not isinstance(request_key, str):
                                    add_issue(
                                        index,
                                        "MCP-MRTR-003",
                                        "inputRequests keys must be strings.",
                                    )
                                    continue
                                if not _valid_mrtr_input_request(input_request):
                                    add_issue(
                                        index,
                                        "MCP-MRTR-004",
                                        f"inputRequests entry {request_key!r} has an "
                                        "unsupported method or malformed params.",
                                    )
                                    continue
                                input_method = input_request["method"]
                                request_methods[request_key] = input_method
                                capability = {
                                    "elicitation/create": "elicitation",
                                    "sampling/createMessage": "sampling",
                                    "roots/list": "roots",
                                }[input_method]
                                capability_supported = _is_mapping(
                                    client_capabilities
                                ) and _is_mapping(client_capabilities.get(capability))
                                if input_method == "elicitation/create":
                                    elicitation_params = input_request.get("params")
                                    mode = (
                                        elicitation_params.get("mode")
                                        if _is_mapping(elicitation_params)
                                        else None
                                    )
                                    elicitation_capabilities = (
                                        client_capabilities.get("elicitation")
                                        if _is_mapping(client_capabilities)
                                        else None
                                    )
                                    mode_capability = "form" if mode == "form" else "url"
                                    capability_supported = _is_mapping(
                                        elicitation_capabilities
                                    ) and _is_mapping(elicitation_capabilities.get(mode_capability))
                                if not capability_supported:
                                    add_issue(
                                        index,
                                        "MCP-MRTR-005",
                                        f"inputRequests entry {request_key!r} requires "
                                        f"client capability {capability}.",
                                    )
                    if "requestState" in result and not isinstance(request_state, str):
                        add_issue(
                            index,
                            "MCP-MRTR-002",
                            "input_required requestState must be a string when present.",
                        )
                    if not request_methods and "requestState" not in result:
                        add_issue(
                            index,
                            "MCP-MRTR-002",
                            "input_required must contain at least one valid input request "
                            "or a requestState string.",
                        )
                    original_request = messages[request_index].message
                    original_params = original_request.get("params")
                    original_id_value = original_request.get("id")
                    if (
                        isinstance(original_request.get("method"), str)
                        and _is_mapping(original_params)
                        and _valid_id(original_id_value)
                    ):
                        mrtr_pending.append(
                            (
                                request_method,
                                _mrtr_base_params(original_params),
                                request_state if isinstance(request_state, str) else None,
                                request_methods,
                                _id_key(original_id_value),
                            )
                        )
                list_methods = {
                    "tools/list",
                    "resources/list",
                    "resources/templates/list",
                    "prompts/list",
                }
                if request_method in list_methods and _is_mapping(result):
                    if "nextCursor" in result and not isinstance(result.get("nextCursor"), str):
                        add_issue(
                            index,
                            "MCP-PAGINATION-001",
                            "List result nextCursor must be a string when present.",
                        )
                    request_params = messages[request_index].message.get("params")
                    request_cursor = (
                        request_params.get("cursor") if _is_mapping(request_params) else None
                    )
                    next_cursor = result.get("nextCursor")
                    if next_cursor is None:
                        pagination_expected.pop(request_method, None)
                        pagination_seen.pop(request_method, None)
                    elif isinstance(next_cursor, str):
                        expected_cursor = pagination_expected.get(request_method)
                        seen_cursors = pagination_seen.setdefault(request_method, set())
                        if request_cursor != expected_cursor:
                            seen_cursors.clear()
                            if isinstance(request_cursor, str):
                                seen_cursors.add(request_cursor)
                        if next_cursor in seen_cursors:
                            add_issue(
                                index,
                                "MCP-PAGINATION-003",
                                "List pagination contains a repeated cursor cycle.",
                            )
                        seen_cursors.add(next_cursor)
                        pagination_expected[request_method] = next_cursor

                if request_method in {
                    "resources/list",
                    "resources/templates/list",
                    "prompts/list",
                }:
                    list_field = {
                        "resources/list": "resources",
                        "resources/templates/list": "resourceTemplates",
                        "prompts/list": "prompts",
                    }[request_method]
                    if not _is_mapping(result) or not isinstance(result.get(list_field), list):
                        add_issue(
                            index,
                            "MCP-LISTS-001",
                            f"{request_method} result must contain a {list_field} array.",
                        )
                    else:
                        descriptors = result[list_field]
                        descriptor_names: set[str] = set()
                        for descriptor in descriptors:
                            if request_method == "resources/list":
                                identifier_field = "uri"
                            elif request_method == "resources/templates/list":
                                identifier_field = "uriTemplate"
                            else:
                                identifier_field = "name"
                            valid_descriptor = (
                                _is_mapping(descriptor)
                                and isinstance(descriptor.get(identifier_field), str)
                                and bool(descriptor.get(identifier_field, "").strip())
                                and (
                                    request_method == "prompts/list"
                                    or (
                                        isinstance(descriptor.get("name"), str)
                                        and bool(descriptor.get("name", "").strip())
                                    )
                                )
                            )
                            descriptor_key = (
                                descriptor.get(identifier_field)
                                if _is_mapping(descriptor)
                                else None
                            )
                            if not valid_descriptor:
                                add_issue(
                                    index,
                                    "MCP-LISTS-002",
                                    f"Each {list_field} entry must include its required "
                                    "non-empty identifier fields.",
                                )
                                continue
                            if not isinstance(descriptor_key, str):
                                add_issue(
                                    index,
                                    "MCP-LISTS-002",
                                    f"Each {list_field} entry must include its required "
                                    "non-empty identifier fields.",
                                )
                                continue
                            if descriptor_key in descriptor_names:
                                add_issue(
                                    index,
                                    "MCP-LISTS-003",
                                    f"{list_field} contains duplicate identifiers.",
                                )
                            descriptor_names.add(descriptor_key)
                            if request_method in {
                                "resources/list",
                                "resources/templates/list",
                            }:
                                invalid_metadata = (
                                    (
                                        "title" in descriptor
                                        and not isinstance(descriptor.get("title"), str)
                                    )
                                    or (
                                        "description" in descriptor
                                        and not isinstance(descriptor.get("description"), str)
                                    )
                                    or (
                                        "mimeType" in descriptor
                                        and not isinstance(descriptor.get("mimeType"), str)
                                    )
                                    or (
                                        "annotations" in descriptor
                                        and not _is_mapping(descriptor.get("annotations"))
                                    )
                                    or (
                                        "size" in descriptor
                                        and (
                                            isinstance(descriptor.get("size"), bool)
                                            or not isinstance(descriptor.get("size"), int)
                                            or descriptor.get("size", -1) < 0
                                        )
                                    )
                                    or (
                                        "icons" in descriptor
                                        and not isinstance(descriptor.get("icons"), list)
                                    )
                                )
                            else:
                                arguments = descriptor.get("arguments")
                                invalid_arguments = "arguments" in descriptor and not isinstance(
                                    arguments, list
                                )
                                if isinstance(arguments, list):
                                    argument_names: set[str] = set()
                                    for argument in arguments:
                                        if (
                                            not _is_mapping(argument)
                                            or not isinstance(argument.get("name"), str)
                                            or not argument.get("name", "").strip()
                                            or (
                                                "description" in argument
                                                and not isinstance(argument.get("description"), str)
                                            )
                                            or (
                                                "required" in argument
                                                and not isinstance(argument.get("required"), bool)
                                            )
                                        ):
                                            invalid_arguments = True
                                            continue
                                        argument_name = argument["name"]
                                        if argument_name in argument_names:
                                            invalid_arguments = True
                                        argument_names.add(argument_name)
                                invalid_metadata = (
                                    (
                                        "title" in descriptor
                                        and not isinstance(descriptor.get("title"), str)
                                    )
                                    or (
                                        "description" in descriptor
                                        and not isinstance(descriptor.get("description"), str)
                                    )
                                    or invalid_arguments
                                )
                            if invalid_metadata:
                                add_issue(
                                    index,
                                    "MCP-LISTS-004",
                                    f"{list_field} entry contains malformed optional metadata.",
                                )

                    if is_stateless and _is_mapping(result):
                        ttl_ms = result.get("ttlMs")
                        if isinstance(ttl_ms, bool) or not isinstance(ttl_ms, int) or ttl_ms < 0:
                            add_issue(
                                index,
                                "MCP-LISTS-005",
                                f"2026-07-28 {request_method} result must include a "
                                "non-negative integer ttlMs.",
                            )
                        if not isinstance(result.get("cacheScope"), str) or result.get(
                            "cacheScope"
                        ) not in {"public", "private"}:
                            add_issue(
                                index,
                                "MCP-LISTS-006",
                                f"2026-07-28 {request_method} result must include "
                                "cacheScope public or private.",
                            )

                if request_method == "server/discover" and is_stateless:
                    if not _is_mapping(result):
                        add_issue(
                            index,
                            "MCP-DISCOVER-001",
                            "server/discover result must be an object.",
                        )
                    else:
                        versions = result.get("supportedVersions")
                        if (
                            not isinstance(versions, list)
                            or not versions
                            or any(
                                not isinstance(version, str) or not version for version in versions
                            )
                            or "2026-07-28" not in versions
                            or len(set(versions)) != len(versions)
                        ):
                            add_issue(
                                index,
                                "MCP-DISCOVER-002",
                                "server/discover must include a non-empty, unique "
                                "supportedVersions string array.",
                            )
                        if not _is_mapping(result.get("capabilities")):
                            add_issue(
                                index,
                                "MCP-DISCOVER-003",
                                "server/discover must include an object capabilities.",
                            )
                        if (
                            isinstance(result.get("ttlMs"), bool)
                            or not isinstance(result.get("ttlMs"), int)
                            or result.get("ttlMs", -1) < 0
                        ):
                            add_issue(
                                index,
                                "MCP-DISCOVER-004",
                                "2026-07-28 server/discover must include a non-negative "
                                "integer ttlMs.",
                            )
                        if not isinstance(result.get("cacheScope"), str) or result.get(
                            "cacheScope"
                        ) not in {"public", "private"}:
                            add_issue(
                                index,
                                "MCP-DISCOVER-005",
                                "2026-07-28 server/discover must include cacheScope "
                                "public or private.",
                            )
                        discover_meta = result.get("_meta")
                        if discover_meta is not None and not _is_mapping(discover_meta):
                            add_issue(
                                index,
                                "MCP-DISCOVER-006",
                                "Optional server/discover _meta must be an object.",
                            )
                        elif _is_mapping(discover_meta):
                            server_info = discover_meta.get("io.modelcontextprotocol/serverInfo")
                            if server_info is not None and (
                                not _is_mapping(server_info)
                                or not isinstance(server_info.get("name"), str)
                                or not isinstance(server_info.get("version"), str)
                            ):
                                add_issue(
                                    index,
                                    "MCP-DISCOVER-007",
                                    "Optional serverInfo metadata must include string name "
                                    "and version.",
                                )

                if request_method == "resources/read":
                    if not _is_mapping(result):
                        add_issue(
                            index,
                            "MCP-READ-002",
                            "resources/read result must be an object.",
                        )
                    elif not (is_stateless and result.get("resultType") == "input_required"):
                        contents = result.get("contents")
                        if not isinstance(contents, list):
                            add_issue(
                                index,
                                "MCP-READ-002",
                                "resources/read result must contain a contents array.",
                            )
                        elif any(not _valid_resource_content(entry) for entry in contents):
                            add_issue(
                                index,
                                "MCP-READ-003",
                                "Each resource content must include a non-empty uri and exactly "
                                "one string text or blob field.",
                            )
                    if (
                        is_stateless
                        and _is_mapping(result)
                        and result.get("resultType") != "input_required"
                    ):
                        ttl_ms = result.get("ttlMs")
                        if isinstance(ttl_ms, bool) or not isinstance(ttl_ms, int) or ttl_ms < 0:
                            add_issue(
                                index,
                                "MCP-READ-004",
                                "2026-07-28 resources/read result must include a "
                                "non-negative integer ttlMs.",
                            )
                        if not isinstance(result.get("cacheScope"), str) or result.get(
                            "cacheScope"
                        ) not in {"public", "private"}:
                            add_issue(
                                index,
                                "MCP-READ-005",
                                "2026-07-28 resources/read result must include cacheScope "
                                "public or private.",
                            )

                if request_method == "prompts/get":
                    if not _is_mapping(result):
                        add_issue(
                            index,
                            "MCP-PROMPT-GET-003",
                            "prompts/get result must be an object.",
                        )
                    elif is_stateless and result.get("resultType") == "input_required":
                        pass
                    else:
                        prompt_messages = result.get("messages")
                        if not isinstance(prompt_messages, list):
                            add_issue(
                                index,
                                "MCP-PROMPT-GET-003",
                                "prompts/get result must contain a messages array.",
                            )
                        elif any(
                            not _is_mapping(prompt_message)
                            or not isinstance(prompt_message.get("role"), str)
                            or prompt_message.get("role") not in {"user", "assistant"}
                            or not _valid_prompt_content(prompt_message.get("content"))
                            for prompt_message in prompt_messages
                        ):
                            add_issue(
                                index,
                                "MCP-PROMPT-GET-004",
                                "Each prompt message must use a user or assistant role and "
                                "a valid content block.",
                            )
                        if "description" in result and not isinstance(
                            result.get("description"), str
                        ):
                            add_issue(
                                index,
                                "MCP-PROMPT-GET-005",
                                "prompts/get description must be a string when present.",
                            )

                if request_method == "tools/call":
                    if not _is_mapping(result):
                        add_issue(
                            index,
                            "MCP-CALL-004",
                            "tools/call result must be an object.",
                        )
                    elif is_stateless and result.get("resultType") == "input_required":
                        pass
                    else:
                        content = result.get("content")
                        if not isinstance(content, list):
                            add_issue(
                                index,
                                "MCP-CALL-005",
                                "tools/call result must contain a content array.",
                            )
                        elif any(not _valid_prompt_content(block) for block in content):
                            add_issue(
                                index,
                                "MCP-CALL-006",
                                "Each tools/call content entry must use a supported content "
                                "block structure.",
                            )
                        if "isError" in result and not isinstance(result.get("isError"), bool):
                            add_issue(
                                index,
                                "MCP-CALL-007",
                                "tools/call isError must be a boolean when present.",
                            )
                        if "structuredContent" in result and not _is_mapping(
                            result.get("structuredContent")
                        ):
                            add_issue(
                                index,
                                "MCP-CALL-008",
                                "tools/call structuredContent must be an object when present.",
                            )
                        if "_meta" in result and not _is_mapping(result.get("_meta")):
                            add_issue(
                                index,
                                "MCP-CALL-009",
                                "tools/call _meta must be an object when present.",
                            )

                if request_method == "tools/list":
                    if not _is_mapping(result) or not isinstance(result.get("tools"), list):
                        add_issue(
                            index,
                            "MCP-TOOLS-001",
                            "tools/list result must contain a tools array.",
                        )
                    else:
                        tool_names: set[str] = set()
                        for tool in result["tools"]:
                            if (
                                not _is_mapping(tool)
                                or not isinstance(tool.get("name"), str)
                                or not tool.get("name", "").strip()
                                or not _is_mapping(tool.get("inputSchema"))
                            ):
                                add_issue(
                                    index,
                                    "MCP-TOOLS-002",
                                    "Each listed tool must include a non-empty name and "
                                    "object inputSchema.",
                                )
                                continue
                            tool_name = tool["name"]
                            if tool_name in tool_names:
                                add_issue(
                                    index,
                                    "MCP-TOOLS-005",
                                    "tools/list contains duplicate tool names.",
                                )
                            tool_names.add(tool_name)
                            if (
                                (
                                    "description" in tool
                                    and not isinstance(tool.get("description"), str)
                                )
                                or (
                                    "annotations" in tool
                                    and not _is_mapping(tool.get("annotations"))
                                )
                                or (
                                    "outputSchema" in tool
                                    and not _is_mapping(tool.get("outputSchema"))
                                )
                            ):
                                add_issue(
                                    index,
                                    "MCP-TOOLS-006",
                                    "Optional tool description, annotations, and outputSchema "
                                    "must use their documented object/string shapes.",
                                )

                    if is_stateless and _is_mapping(result):
                        if (
                            isinstance(result.get("ttlMs"), bool)
                            or not isinstance(result.get("ttlMs"), int)
                            or result.get("ttlMs", -1) < 0
                        ):
                            add_issue(
                                index,
                                "MCP-TOOLS-003",
                                "2026-07-28 tools/list result must include integer ttlMs.",
                            )
                        if not isinstance(result.get("cacheScope"), str) or result.get(
                            "cacheScope"
                        ) not in {"public", "private"}:
                            add_issue(
                                index,
                                "MCP-TOOLS-004",
                                "2026-07-28 tools/list result must include cacheScope "
                                "public or private.",
                            )

    for (direction, request_id), request_index in pending.items():
        request_method = messages[request_index].message.get("method")
        if direction == "client" and request_method == "subscriptions/listen":
            if request_id not in stateless_subscription_acknowledgements:
                add_issue(
                    request_index,
                    "MCP-SUBSCRIPTIONS-015",
                    "An open subscriptions/listen stream ended without a "
                    "preceding acknowledgement.",
                )
            continue
        add_issue(
            request_index,
            "JSONRPC-011",
            f"Request {request_id[1]!r} from {direction} has no matching response.",
        )

    return ProtocolValidationResult(
        valid=not issues,
        messages_checked=len(messages),
        checks_run=checks_run,
        issues=tuple(issues),
    )
