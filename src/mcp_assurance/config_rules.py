"""Evidence-backed static rules for MCP server configuration."""
from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import urlparse

from mcp_assurance.config import ConfigDocument
from mcp_assurance.models import Finding, Severity

_SECRET_KEY = re.compile(r"(?:TOKEN|API[_-]?KEY|SECRET|PASSWORD|PASSWD|PRIVATE[_-]?KEY)", re.IGNORECASE)
_PLACEHOLDER = re.compile(r"^\$\{[^}]+\}$")


def _finding(
    rule_id: str, title: str, description: str, severity: Severity,
    confidence: float, asset: str, evidence: list[str], remediation: str,
) -> Finding:
    return Finding(
        rule_id=rule_id, title=title, description=description, severity=severity,
        confidence=confidence, asset=asset, evidence=evidence, remediation=remediation,
        references=["https://code.visualstudio.com/docs/agents/reference/mcp-configuration"],
    )


def evaluate_config(document: ConfigDocument) -> Iterable[Finding]:
    """Yield findings without exposing environment values or executing configured commands."""
    for name, server in sorted(document.servers.items()):
        asset = f"{document.source}#servers/{name}"
        env = server.get("env")
        if isinstance(env, dict):
            for key, value in sorted(env.items()):
                if (
                    isinstance(key, str) and _SECRET_KEY.search(key)
                    and isinstance(value, str) and value.strip()
                    and not _PLACEHOLDER.fullmatch(value.strip())
                ):
                    yield _finding(
                        "MCP-CFG-001", "Potential hard-coded credential in environment",
                        "A credential-like environment variable contains a literal value. The value is intentionally not included in evidence or reports.",
                        Severity.HIGH, 0.99, asset,
                        [f"env key '{key}' has a non-empty literal value; value redacted."],
                        "Move the credential to a supported secret store or environment-variable reference. Do not commit credentials to configuration files.",
                    )

        command = server.get("command")
        args = server.get("args")
        if isinstance(command, str):
            executable = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
            shell_names = {"sh", "bash", "zsh", "fish", "pwsh", "powershell", "cmd", "cmd.exe"}
            arg_values = [item.lower() for item in args if isinstance(item, str)] if isinstance(args, list) else []
            if executable in shell_names and any(item in {"-c", "-command", "/c", "/k"} for item in arg_values):
                yield _finding(
                    "MCP-CFG-002", "Shell command string configured for MCP server",
                    "The server is launched through a command interpreter with a command-string switch. This can increase injection and quoting risk when configuration values are composed dynamically.",
                    Severity.MEDIUM, 0.91, asset,
                    [f"command uses interpreter '{executable}'", "arguments include a shell command-string switch"],
                    "Prefer launching the server executable directly with a fixed argument array. If a shell is unavoidable, strictly control and review every interpolated value.",
                )

        endpoint = server.get("url")
        if isinstance(endpoint, str):
            parsed = urlparse(endpoint)
            host = (parsed.hostname or "").lower()
            if parsed.scheme == "http" and parsed.hostname and host not in {"localhost", "127.0.0.1", "::1"}:
                yield _finding(
                    "MCP-CFG-003", "Remote MCP endpoint uses unencrypted HTTP",
                    "A non-loopback HTTP endpoint does not provide transport encryption. Credentials and protocol data may be exposed in transit.",
                    Severity.HIGH, 0.98, asset,
                    ["endpoint scheme is http", f"endpoint host is '{host}'"],
                    "Use HTTPS with certificate validation. Do not suppress this finding merely because the endpoint is on a trusted network.",
                )

        docker_args = [item.lower() for item in args if isinstance(item, str)] if isinstance(args, list) else []
        risky = [item for item in docker_args if item == "--privileged" or item.startswith("--pid=host") or item in {"-v", "/:/host"}]
        if isinstance(command, str) and command.replace("\\", "/").rsplit("/", 1)[-1].lower() == "docker" and risky:
            yield _finding(
                "MCP-CFG-004", "Docker server configured with elevated host access",
                "The Docker invocation includes an option associated with broad host-level privileges or namespace access.",
                Severity.HIGH, 0.97, asset, [f"docker args include risky option '{risky[0]}'"],
                "Remove privileged host access. Grant only the specific filesystem, device, and namespace permissions required by the server.",
            )
