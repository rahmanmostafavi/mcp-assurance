"""Opt-in, read-only MCP Streamable HTTP probe.

Only HTTPS targets with an exact hostname allowlist are accepted. DNS results
are checked and the socket is pinned to a validated public IP to prevent
re-resolution between validation and connection. Credentials are not loaded
unless a caller explicitly supplies a validated bearer token. No tools/call
requests are sent.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_RESPONSE_BYTES = 1_048_576
DEFAULT_TIMEOUT_SECONDS = 5.0
PROTOCOL_VERSION = "2025-11-25"
STATELESS_PROTOCOL_VERSION = "2026-07-28"
SUPPORTED_PROTOCOL_VERSIONS = (PROTOCOL_VERSION, STATELESS_PROTOCOL_VERSION)


class LiveProbeError(ValueError):
    """Raised when a live probe cannot safely complete."""


@dataclass(frozen=True)
class AuthorizedEndpoint:
    """An HTTPS endpoint authorized for one read-only probe."""

    url: str
    hostname: str
    port: int
    request_target: str
    pinned_ip: str


@dataclass
class ProbeSession:
    """A legacy MCP session identifier assigned by the remote server."""

    session_id: str | None = None


def _validate_session_id(value: str) -> str:
    if (
        not value
        or len(value) > 512
        or not value.isascii()
        or any(ord(character) < 33 or ord(character) > 126 for character in value)
    ):
        raise LiveProbeError("Server returned an invalid MCP session identifier.")
    return value


def _validate_bearer_token(value: str | None) -> str | None:
    if value is None:
        return None
    if len(value) > 8192 or re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", value) is None:
        raise LiveProbeError("Bearer token contains invalid characters or exceeds the size limit.")
    return value


def authorize_endpoint(
    url: str,
    allowed_hosts: tuple[str, ...],
    *,
    resolver: object = socket.getaddrinfo,
) -> AuthorizedEndpoint:
    """Validate an exact host allowlist and pin a public DNS result."""
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise LiveProbeError("Target URL is malformed or has an invalid port.") from exc
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or port not in (None, 443)
    ):
        raise LiveProbeError("Target must be a credential-free HTTPS URL on port 443.")
    hostname = parsed.hostname.rstrip(".").lower()
    normalized_allowlist = {host.rstrip(".").lower() for host in allowed_hosts}
    if not normalized_allowlist or hostname not in normalized_allowlist:
        raise LiveProbeError("Target hostname must exactly match an --allow-host entry.")
    try:
        records = resolver(hostname, 443, type=socket.SOCK_STREAM)  # type: ignore[operator]
    except OSError as exc:
        raise LiveProbeError("Target hostname could not be resolved.") from exc
    addresses = {record[4][0] for record in records}
    if not addresses:
        raise LiveProbeError("Target hostname resolved to no addresses.")
    try:
        parsed_addresses = [ipaddress.ip_address(value) for value in addresses]
    except ValueError as exc:
        raise LiveProbeError("DNS returned an invalid IP address.") from exc
    if any(not address.is_global for address in parsed_addresses):
        raise LiveProbeError("All target DNS addresses must be globally routable.")
    pinned_ip = sorted(addresses)[0]
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"
    return AuthorizedEndpoint(f"https://{hostname}", hostname, 443, target, pinned_ip)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that never performs a second DNS lookup."""

    def __init__(self, endpoint: AuthorizedEndpoint, timeout: float) -> None:
        ssl_context = ssl.create_default_context()
        super().__init__(
            endpoint.hostname,
            endpoint.port,
            timeout=timeout,
            context=ssl_context,
        )
        self._ssl_context = ssl_context
        self._pinned_ip = endpoint.pinned_ip

    def connect(self) -> None:
        raw_socket = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._ssl_context.wrap_socket(raw_socket, server_hostname=self.host)


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise LiveProbeError("Server response contains a duplicate JSON property.")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> object:
    """Reject JavaScript-style constants that are not valid JSON values."""
    raise LiveProbeError(f"Server response contains a non-standard JSON constant: {value}.")


def _decode_sse_messages(raw: bytes) -> list[dict[str, object]]:
    """Decode bounded MCP message events from a UTF-8 server-sent event stream."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LiveProbeError("Server returned an invalid UTF-8 SSE response.") from exc

    messages: list[dict[str, object]] = []
    event_name = "message"
    data_lines: list[str] = []

    def dispatch_event() -> None:
        nonlocal event_name, data_lines
        data = "\n".join(data_lines)
        if data:
            if event_name != "message":
                raise LiveProbeError("Server returned an unsupported SSE event type.")
            try:
                message = json.loads(
                    data,
                    object_pairs_hook=_unique_json_object,
                    parse_constant=_reject_json_constant,
                )
            except LiveProbeError:
                raise
            except json.JSONDecodeError as exc:
                raise LiveProbeError("Server returned an invalid JSON-RPC SSE event.") from exc
            if not isinstance(message, dict):
                raise LiveProbeError("SSE event data must be a JSON-RPC object.")
            messages.append(message)
        event_name = "message"
        data_lines = []

    for line in text.splitlines():
        if not line:
            dispatch_event()
        elif line.startswith(":"):
            continue
        elif ":" in line:
            field, value = line.split(":", 1)
            if value.startswith(" "):
                value = value[1:]
            if field == "event":
                event_name = value
            elif field == "data":
                data_lines.append(value)
    dispatch_event()
    return messages


def _validate_jsonrpc_response(
    response: dict[str, object],
    request: dict[str, object],
) -> dict[str, object]:
    """Validate the JSON-RPC response envelope and its exact request ID."""
    expected_id = request.get("id")
    response_id = response.get("id")
    if (
        response.get("jsonrpc") != "2.0"
        or isinstance(response_id, bool)
        or type(response_id) is not type(expected_id)
        or response_id != expected_id
    ):
        raise LiveProbeError("Server returned a mismatched JSON-RPC response envelope.")
    if ("result" in response) == ("error" in response):
        raise LiveProbeError("JSON-RPC response must contain exactly one of result or error.")
    error = response.get("error")
    if "error" in response and (
        not isinstance(error, dict)
        or isinstance(error.get("code"), bool)
        or not isinstance(error.get("code"), int)
        or not isinstance(error.get("message"), str)
    ):
        raise LiveProbeError("Server returned a malformed JSON-RPC error response.")
    return response


def _post_json(
    endpoint: AuthorizedEndpoint,
    payload: dict[str, object],
    *,
    timeout: float,
    max_response_bytes: int,
    notification: bool = False,
    protocol_version: str | None = None,
    method_header: str | None = None,
    session: ProbeSession | None = None,
    allow_session_assignment: bool = False,
    bearer_token: str | None = None,
) -> dict[str, object] | None:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    connection = _PinnedHTTPSConnection(endpoint, timeout)
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if protocol_version is not None:
        headers["MCP-Protocol-Version"] = protocol_version
    if method_header is not None:
        headers["Mcp-Method"] = method_header
    if session is not None and session.session_id is not None:
        headers["Mcp-Session-Id"] = session.session_id
    if bearer_token is not None:
        headers["Authorization"] = f"Bearer {bearer_token}"
    try:
        connection.request(
            "POST",
            endpoint.request_target,
            body=body,
            headers=headers,
        )
        response = connection.getresponse()
        response_session_id = response.getheader("Mcp-Session-Id")
        if response_session_id is not None:
            if protocol_version == STATELESS_PROTOCOL_VERSION or session is None:
                raise LiveProbeError(
                    "Stateless MCP responses must not assign a session identifier."
                )
            response_session_id = _validate_session_id(response_session_id)
            if session.session_id is None:
                if not allow_session_assignment:
                    raise LiveProbeError(
                        "Server assigned a session outside the initialize response."
                    )
                session.session_id = response_session_id
            elif session.session_id != response_session_id:
                raise LiveProbeError("Server changed the MCP session identifier during the probe.")
        if notification:
            if response.status != 202:
                raise LiveProbeError("Server must accept notifications with HTTP 202.")
            raw_notification = response.read(max_response_bytes + 1)
            if len(raw_notification) > max_response_bytes or raw_notification:
                raise LiveProbeError("Notification response must have an empty body.")
            return None
        if response.status != 200:
            raise LiveProbeError(f"Server returned HTTP status {response.status}.")
        content_type = response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
        raw = response.read(max_response_bytes + 1)
        if len(raw) > max_response_bytes:
            raise LiveProbeError("Server response exceeded the configured size limit.")
        if content_type == "application/json":
            try:
                decoded = raw.decode("utf-8")
                result = json.loads(
                    decoded,
                    object_pairs_hook=_unique_json_object,
                    parse_constant=_reject_json_constant,
                )
            except LiveProbeError:
                raise
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise LiveProbeError("Server returned an invalid JSON response.") from exc
            if not isinstance(result, dict):
                raise LiveProbeError("Server response must be a JSON-RPC object.")
            return _validate_jsonrpc_response(result, payload)
        if content_type == "text/event-stream":
            messages = _decode_sse_messages(raw)
            request_id = payload.get("id")
            responses = [
                message
                for message in messages
                if "id" in message
                and not isinstance(message.get("id"), bool)
                and type(message.get("id")) is type(request_id)
                and message.get("id") == request_id
                and ("result" in message or "error" in message)
            ]
            if any("method" in message and "id" in message for message in messages):
                raise LiveProbeError("Server-initiated JSON-RPC requests are not supported.")
            if len(responses) != 1:
                raise LiveProbeError(
                    "SSE response did not contain exactly one matching JSON-RPC response."
                )
            return _validate_jsonrpc_response(responses[0], payload)
        raise LiveProbeError(
            "Server response content type must be application/json or text/event-stream."
        )
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise LiveProbeError("Network request failed or timed out.") from exc
    finally:
        connection.close()


def _delete_session(
    endpoint: AuthorizedEndpoint,
    session: ProbeSession,
    *,
    timeout: float,
    max_response_bytes: int,
    bearer_token: str | None = None,
) -> str:
    """Attempt to terminate only the session created by this probe."""
    if session.session_id is None:
        return "not_required"
    connection = _PinnedHTTPSConnection(endpoint, timeout)
    headers = {
        "MCP-Protocol-Version": PROTOCOL_VERSION,
        "Mcp-Session-Id": session.session_id,
    }
    if bearer_token is not None:
        headers["Authorization"] = f"Bearer {bearer_token}"
    try:
        connection.request("DELETE", endpoint.request_target, headers=headers)
        response = connection.getresponse()
        if response.status == 405:
            return "unsupported"
        if response.status == 404:
            session.session_id = None
            return "already_closed"
        if response.status not in {200, 202, 204}:
            raise LiveProbeError(
                f"Server returned HTTP status {response.status} while closing the MCP session."
            )
        body = response.read(max_response_bytes + 1)
        if len(body) > max_response_bytes:
            raise LiveProbeError("Session termination response exceeded the configured size limit.")
        session.session_id = None
        return "terminated"
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise LiveProbeError("MCP session termination request failed or timed out.") from exc
    finally:
        connection.close()


def _cleanup_probe_session(
    endpoint: AuthorizedEndpoint,
    session: ProbeSession,
    *,
    timeout: float,
    max_response_bytes: int,
    bearer_token: str | None = None,
) -> dict[str, object]:
    created = session.session_id is not None
    if not created:
        return {"session_created": False, "session_cleanup": "not_required"}
    try:
        status = _delete_session(
            endpoint,
            session,
            timeout=timeout,
            max_response_bytes=max_response_bytes,
            bearer_token=bearer_token,
        )
    except LiveProbeError as exc:
        return {
            "session_created": True,
            "session_cleanup": "failed",
            "session_cleanup_error": str(exc),
        }
    return {"session_created": True, "session_cleanup": status}


def run_read_only_probe(
    url: str,
    allowed_hosts: tuple[str, ...],
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
    protocol_version: str = PROTOCOL_VERSION,
    bearer_token: str | None = None,
) -> dict[str, object]:
    """Run a bounded read-only probe for a supported MCP protocol revision."""
    if not 0 < timeout <= 30:
        raise LiveProbeError("Timeout must be greater than 0 and at most 30 seconds.")
    if not 1 <= max_response_bytes <= MAX_RESPONSE_BYTES:
        raise LiveProbeError(f"Response limit must be between 1 and {MAX_RESPONSE_BYTES} bytes.")
    if protocol_version not in SUPPORTED_PROTOCOL_VERSIONS:
        raise LiveProbeError("Unsupported protocol version. Choose 2025-11-25 or 2026-07-28.")
    bearer_token = _validate_bearer_token(bearer_token)
    endpoint = authorize_endpoint(url, allowed_hosts)
    if protocol_version == STATELESS_PROTOCOL_VERSION:
        request_meta = {
            "io.modelcontextprotocol/protocolVersion": STATELESS_PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientInfo": {
                "name": "MCP Assurance",
                "version": "0.1.0",
            },
            "io.modelcontextprotocol/clientCapabilities": {},
        }
        discovered = _post_json(
            endpoint,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "server/discover",
                "params": {"_meta": request_meta},
            },
            timeout=timeout,
            max_response_bytes=max_response_bytes,
            protocol_version=STATELESS_PROTOCOL_VERSION,
            method_header="server/discover",
            bearer_token=bearer_token,
        )
        discovery = discovered.get("result") if discovered is not None else None
        if (
            discovered is None
            or discovered.get("jsonrpc") != "2.0"
            or discovered.get("id") != 1
            or not isinstance(discovery, dict)
            or not isinstance(discovery.get("supportedVersions"), list)
            or STATELESS_PROTOCOL_VERSION not in discovery["supportedVersions"]
            or not isinstance(discovery.get("capabilities"), dict)
            or not isinstance(discovery["capabilities"].get("tools"), dict)
            or isinstance(discovery.get("ttlMs"), bool)
            or not isinstance(discovery.get("ttlMs"), int)
            or discovery.get("cacheScope") not in {"public", "private"}
        ):
            raise LiveProbeError("Server returned an invalid stateless server/discover response.")
        listed = _post_json(
            endpoint,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {"_meta": request_meta},
            },
            timeout=timeout,
            max_response_bytes=max_response_bytes,
            protocol_version=STATELESS_PROTOCOL_VERSION,
            method_header="tools/list",
            bearer_token=bearer_token,
        )
        result = listed.get("result") if listed is not None else None
        if (
            listed is None
            or listed.get("jsonrpc") != "2.0"
            or listed.get("id") != 2
            or not isinstance(result, dict)
            or result.get("resultType") != "complete"
            or not isinstance(result.get("tools"), list)
            or isinstance(result.get("ttlMs"), bool)
            or not isinstance(result.get("ttlMs"), int)
            or result.get("cacheScope") not in {"public", "private"}
        ):
            raise LiveProbeError("Server returned an invalid stateless tools/list response.")
        tools = result["tools"]
        if any(
            not isinstance(tool, dict)
            or not isinstance(tool.get("name"), str)
            or not tool.get("name")
            or not isinstance(tool.get("inputSchema"), dict)
            for tool in tools
        ):
            raise LiveProbeError("Server returned a malformed tool descriptor.")
        response_meta = discovery.get("_meta")
        server_info = (
            response_meta.get("io.modelcontextprotocol/serverInfo")
            if isinstance(response_meta, dict)
            else None
        )
        if server_info is not None and (
            not isinstance(server_info, dict)
            or not isinstance(server_info.get("name"), str)
            or not isinstance(server_info.get("version"), str)
        ):
            server_info = None
        return {
            "schema_version": 1,
            "target": endpoint.url,
            "pinned_ip": endpoint.pinned_ip,
            "protocol_version": STATELESS_PROTOCOL_VERSION,
            "supported_versions": discovery["supportedVersions"],
            "server_info": server_info,
            "tools_discovered": len(tools),
            "tool_names": [tool["name"] for tool in tools],
            "methods_sent": ["server/discover", "tools/list"],
            "tools_invoked": False,
            "configured_credentials_loaded": False,
            "authorization_headers_sent": bearer_token is not None,
            "result_type": result["resultType"],
            "cache_scope": result["cacheScope"],
            "ttl_ms": result["ttlMs"],
        }
    session = ProbeSession()
    try:
        initialize = _post_json(
            endpoint,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "MCP Assurance", "version": "0.1.0"},
                },
            },
            timeout=timeout,
            max_response_bytes=max_response_bytes,
            session=session,
            allow_session_assignment=True,
            bearer_token=bearer_token,
        )
        if initialize is None or initialize.get("error") is not None:
            raise LiveProbeError("Server rejected the initialize request.")
        server_result = initialize.get("result")
        if (
            isinstance(server_result, dict)
            and server_result.get("protocolVersion") != PROTOCOL_VERSION
        ):
            raise LiveProbeError(
                f"Server negotiated an unsupported protocol version; expected {PROTOCOL_VERSION}."
            )
        if (
            initialize.get("jsonrpc") != "2.0"
            or initialize.get("id") != 1
            or not isinstance(server_result, dict)
            or not isinstance(server_result.get("capabilities"), dict)
            or not isinstance(server_result.get("serverInfo"), dict)
            or not isinstance(server_result["serverInfo"].get("name"), str)
            or not isinstance(server_result["serverInfo"].get("version"), str)
        ):
            raise LiveProbeError("Server returned an invalid initialize response.")
        if "tools" not in server_result["capabilities"]:
            raise LiveProbeError("Server did not advertise the tools capability.")
        _post_json(
            endpoint,
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            timeout=timeout,
            max_response_bytes=max_response_bytes,
            notification=True,
            protocol_version=PROTOCOL_VERSION,
            session=session,
            bearer_token=bearer_token,
        )
        listed = _post_json(
            endpoint,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            timeout=timeout,
            max_response_bytes=max_response_bytes,
            protocol_version=PROTOCOL_VERSION,
            session=session,
            bearer_token=bearer_token,
        )
        list_result = listed.get("result") if listed is not None else None
        if (
            listed is None
            or listed.get("jsonrpc") != "2.0"
            or listed.get("id") != 2
            or not isinstance(list_result, dict)
            or not isinstance(list_result.get("tools"), list)
        ):
            raise LiveProbeError("Server returned an invalid tools/list response.")
        tools = list_result["tools"]
        if any(
            not isinstance(tool, dict)
            or not isinstance(tool.get("name"), str)
            or not tool.get("name")
            or not isinstance(tool.get("inputSchema"), dict)
            for tool in tools
        ):
            raise LiveProbeError("Server returned a malformed tool descriptor.")
    except Exception:
        _cleanup_probe_session(
            endpoint,
            session,
            timeout=timeout,
            max_response_bytes=max_response_bytes,
            bearer_token=bearer_token,
        )
        raise
    cleanup_report = _cleanup_probe_session(
        endpoint,
        session,
        timeout=timeout,
        max_response_bytes=max_response_bytes,
        bearer_token=bearer_token,
    )
    return {
        "schema_version": 1,
        "target": endpoint.url,
        "pinned_ip": endpoint.pinned_ip,
        "protocol_version": PROTOCOL_VERSION,
        "server_info": server_result.get("serverInfo"),
        "tools_discovered": len(tools),
        "tool_names": [tool["name"] for tool in tools],
        "methods_sent": ["initialize", "notifications/initialized", "tools/list"],
        "tools_invoked": False,
        "configured_credentials_loaded": False,
        "authorization_headers_sent": bearer_token is not None,
        **cleanup_report,
    }
