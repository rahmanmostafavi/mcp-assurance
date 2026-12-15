"""Evidence-backed static rules for MCP server configuration."""
from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import urlparse

from mcp_assurance.config import ConfigDocument
from mcp_assurance.models import Finding, Severity

_SECRET_KEY = re.compile(
    r"(?:TOKEN|API[_-]?KEY|SECRET|PASSWORD|PASSWD|PRIVATE[_-]?KEY)",
    re.IGNORECASE,
)
_PLACEHOLDER = re.compile(r"^\$\{[^}]+\}$")
_SHELL_NAMES = {"sh", "bash", "zsh", "fish", "pwsh", "powershell", "cmd", "cmd.exe"}
_SHELL_SWITCHES = {"-c", "-command", "/c", "/k"}
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _finding(
    rule_id: str,
    title: str,
    description: str,
    severity: Severity,
    confidence: float,
    asset: str,
    evidence: list[str],
    remediation: str,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        asset=asset,
        evidence=evidence,
        remediation=remediation,
        references=[
            "https://code.visualstudio.com/docs/agents/reference/mcp-configuration"
        ],
    )


def _string_args(server: dict[str, object]) -> list[str]:
    args = server.get("args")
    if not isinstance(args, list):
        return []
    return [item.lower() for item in args if isinstance(item, str)]


def _executable(command: object) -> str | None:
    if not isinstance(command, str):
        return None
    return command.replace("\\", "/").rsplit("/", 1)[-1].lower()


def evaluate_config(document: ConfigDocument) -> Iterable[Finding]:
    """Yield findings without exposing environment values or executing configured commands."""
    for name, server in sorted(document.servers.items()):
        asset = f"{document.source}#servers/{name}"
        env = server.get("env")
        if isinstance(env, dict):
            for key, value in sorted(env.items(), key=lambda item: str(item[0])):
                if (
                    isinstance(key, str)
                    and _SECRET_KEY.search(key)
                    and isinstance(value, str)
                    and value.strip()
                    and not _PLACEHOLDER.fullmatch(value.strip())
                ):
                    yield _finding(
                        "MCP-CFG-001",
                        "Potential hard-coded credential in environment",
                        (
                            "A credential-like environment variable contains a literal value. "
                            "The value is intentionally not included in evidence or reports."
                        ),
                        Severity.HIGH,
                        0.99,
                        asset,
                        [f"env key '{key}' has a non-empty literal value; value redacted."],
                        (
                            "Move the credential to a supported secret store or environment-variable "
                            "reference. Do not commit credentials to configuration files."
                        ),
                    )

        executable = _executable(server.get("command"))
        args = _string_args(server)
        if executable in _SHELL_NAMES and any(item in _SHELL_SWITCHES for item in args):
            yield _finding(
                "MCP-CFG-002",
                "Shell command string configured for MCP server",
                (
                    "The server is launched through a command interpreter with a command-string "
                    "switch. This can increase injection and quoting risk when configuration "
                    "values are composed dynamically."
                ),
                Severity.MEDIUM,
                0.91,
                asset,
                [
                    f"command uses interpreter '{executable}'",
                    "arguments include a shell command-string switch",
                ],
                (
                    "Prefer launching the server executable directly with a fixed argument array. "
                    "If a shell is unavoidable, strictly control and review every interpolated value."
                ),
            )

        endpoint = server.get("url")
        if isinstance(endpoint, str):
            try:
                parsed = urlparse(endpoint)
                host = (parsed.hostname or "").lower()
            except ValueError:
                parsed = None
                host = ""
            if (
                parsed is not None
                and parsed.scheme == "http"
                and parsed.hostname
                and host not in _LOOPBACK_HOSTS
            ):
                yield _finding(
                    "MCP-CFG-003",
                    "Remote MCP endpoint uses unencrypted HTTP",
                    (
                        "A non-loopback HTTP endpoint does not provide transport encryption. "
                        "Credentials and protocol data may be exposed in transit."
                    ),
                    Severity.HIGH,
                    0.98,
                    asset,
                    ["endpoint scheme is http", f"endpoint host is '{host}'"],
                    (
                        "Use HTTPS with certificate validation. Do not suppress this finding merely "
                        "because the endpoint is on a trusted network."
                    ),
                )

        risky_docker_args = [
            item
            for item in args
            if item == "--privileged"
            or item.startswith("--pid=host")
            or item in {"-v", "/:/host"}
        ]
        if executable == "docker" and risky_docker_args:
            yield _finding(
                "MCP-CFG-004",
                "Docker server configured with elevated host access",
                (
                    "The Docker invocation includes an option associated with broad host-level "
                    "privileges or namespace access."
                ),
                Severity.HIGH,
                0.97,
                asset,
                [f"docker args include risky option '{risky_docker_args[0]}'"],
                (
                    "Remove privileged host access. Grant only the specific filesystem, device, "
                    "and namespace permissions required by the server."
                ),
            )
