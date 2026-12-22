"""Evidence-backed static rules for MCP server configuration."""

from __future__ import annotations

import ipaddress
import posixpath
import re
import shlex
from collections.abc import Iterable
from urllib.parse import parse_qsl, urlparse

from mcp_assurance.config import ConfigDocument
from mcp_assurance.models import Finding, Severity

_SECRET_KEY = re.compile(
    r"(?:TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|SECRET|PASSWORD|PASSWD|PRIVATE[_-]?KEY|"
    r"AUTHORIZATION|CREDENTIALS?|COOKIE|SUBSCRIPTION[_-]?KEY)",
    re.IGNORECASE,
)
_QUERY_SECRET_KEY = re.compile(
    r"^(?:access[_-]?token|refresh[_-]?token|id[_-]?token|oauth[_-]?token|"
    r"auth[_-]?token|api[_-]?key|api[_-]?token|x[_-]api[_-]key|"
    r"x[_-]api[_-]token|x[_-]api[_-]secret|x[_-]auth[_-]key|"
    r"x[_-]auth[_-]token|x[_-]access[_-]token|x[_-]amz[_-]security[_-]token|"
    r"ocp[_-]apim[_-]subscription[_-]key|x[_-]subscription[_-]key|"
    r"subscription[_-]key|x[_-]goog[_-]api[_-]key|x[_-]rapidapi[_-]key|"
    r"proxy[_-]authorization|"
    r"set[_-]cookie|cookie|client[_-]?secret|secret|password|passwd|"
    r"credential|credentials|authorization)$",
    re.IGNORECASE,
)
_HEADER_SECRET_KEY = re.compile(
    r"^(?:authorization|proxy[_-]authorization|api[_-]key|api[_-]token|"
    r"x[_-]api[_-]key|x[_-]api[_-]token|x[_-]api[_-]secret|"
    r"x[_-]auth[_-]key|x[_-]auth[_-]token|x[_-]access[_-]token|"
    r"x[_-]amz[_-]security[_-]token|ocp[_-]apim[_-]subscription[_-]key|"
    r"x[_-]subscription[_-]key|subscription[_-]key|"
    r"x[_-]goog[_-]api[_-]key|x[_-]rapidapi[_-]key|"
    r"cookie|set[_-]cookie)$",
    re.IGNORECASE,
)
_PLACEHOLDER = re.compile(
    r"^(?:(?:bearer|basic)\s+)?(?:\$\{[^}]+\}|\$env:[A-Za-z_][A-Za-z0-9_]*|"
    r"\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%)$",
    re.IGNORECASE,
)
_ARG_SECRET_OPTION = re.compile(
    r"^(?:api[-_]?(?:key|token)|access[-_]?token|refresh[-_]?token|"
    r"auth[-_]?token|token|client[-_]?secret|secret|password|passwd|"
    r"subscription[-_]?key|credential)$",
    re.IGNORECASE,
)

_SHELL_NAMES = {"sh", "bash", "zsh", "fish", "pwsh", "powershell", "cmd", "cmd.exe"}
_SHELL_SWITCHES = {"-c", "-command", "/c", "/k"}


def _finding(
    rule_id: str,
    title: str,
    description: str,
    severity: Severity,
    confidence: float,
    asset: str,
    evidence: list[str],
    remediation: str,
    references: list[str] | None = None,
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
        references=references
        or ["https://code.visualstudio.com/docs/agents/reference/mcp-configuration"],
    )


def _string_args(server: dict[str, object]) -> list[str]:
    args = server.get("args")
    if not isinstance(args, list):
        return []
    return [item for item in args if isinstance(item, str)]


def _executable(command: object) -> str | None:
    if not isinstance(command, str):
        return None
    return command.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _is_loopback_host(host: str) -> bool:
    normalized = host.rstrip(".").lower()
    if normalized == "localhost" or normalized.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(normalized)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped.is_loopback
    return address.is_loopback


def _is_sensitive_docker_mount(source: str) -> bool:
    """Match sensitive Unix mount sources after lexical path normalization."""
    normalized = posixpath.normpath(source)
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    return normalized in {"/", "/var/run/docker.sock", "/run/docker.sock"}


_PRIVATE_IP_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_private_ip_literal(host: str) -> bool:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return not address.is_loopback and (
        address.is_link_local or any(address in network for network in _PRIVATE_IP_NETWORKS)
    )


_DOCKER_RUN_VALUE_OPTIONS = {
    "--add-host",
    "--annotation",
    "-a",
    "--attach",
    "--blkio-weight",
    "--blkio-weight-device",
    "--cap-add",
    "--cap-drop",
    "--cgroup-parent",
    "--cgroupns",
    "--cpu-count",
    "--cpu-percent",
    "--cpu-period",
    "--cpu-quota",
    "--cpu-rt-period",
    "--cpu-rt-runtime",
    "--cpu-shares",
    "--cpus",
    "--cpuset-cpus",
    "--cpuset-mems",
    "--device",
    "--device-cgroup-rule",
    "--detach-keys",
    "--dns",
    "--dns-option",
    "--dns-search",
    "--domainname",
    "--entrypoint",
    "-e",
    "--env",
    "--env-file",
    "--expose",
    "--gpus",
    "--group-add",
    "--health-cmd",
    "--health-interval",
    "--health-retries",
    "--health-start-period",
    "--health-timeout",
    "-h",
    "--hostname",
    "--ip",
    "--ip6",
    "--isolation",
    "--ipc",
    "-l",
    "--label",
    "--label-file",
    "--link",
    "--link-local-ip",
    "--log-driver",
    "--log-opt",
    "--mac-address",
    "-m",
    "--memory",
    "--memory-reservation",
    "--memory-swap",
    "--memory-swappiness",
    "--kernel-memory",
    "--mount",
    "--name",
    "--network",
    "--network-alias",
    "--oom-score-adj",
    "--platform",
    "--pid",
    "--pids-limit",
    "-p",
    "--publish",
    "--pull",
    "--restart",
    "--runtime",
    "--security-opt",
    "--shm-size",
    "--stop-signal",
    "--stop-timeout",
    "--storage-opt",
    "--sysctl",
    "--tmpfs",
    "-u",
    "--user",
    "--userns",
    "--ulimit",
    "--uts",
    "-v",
    "--volume",
    "--volumes-from",
    "-w",
    "--workdir",
}


def _docker_run_options(args: list[str]) -> list[str]:
    """Return Docker run options before the image, preserving option values."""
    global_value_options = {
        "--config",
        "-c",
        "--context",
        "-H",
        "--host",
        "-l",
        "--log-level",
        "--tlscacert",
        "--tlscert",
        "--tlskey",
    }
    global_boolean_options = {"-D", "--debug", "--tls", "--tlsverify"}
    index = 0
    while index < len(args) and args[index] != "run":
        argument = args[index]
        if argument == "--" or not argument.startswith("-") or argument == "-":
            return []
        option_name = argument.partition("=")[0]
        if option_name in global_value_options and "=" not in argument:
            if index + 1 >= len(args):
                return []
            index += 1
        elif option_name not in global_value_options | global_boolean_options:
            return []
        index += 1

    if index >= len(args):
        return []
    args = args[index:]

    options: list[str] = []
    index = 1
    while index < len(args):
        argument = args[index]
        if argument == "--":
            break
        if not argument.startswith("-") or argument == "-":
            break
        options.append(argument)
        option_name = argument.partition("=")[0]
        if "=" not in argument and option_name in _DOCKER_RUN_VALUE_OPTIONS:
            if index + 1 >= len(args):
                break
            options.append(args[index + 1])
            index += 1
        index += 1
    return options


def _has_risky_docker_access(args: list[str]) -> bool:
    run_options = _docker_run_options(args)
    if not run_options:
        return False
    args = run_options
    index = 0
    while index < len(args):
        argument = args[index]
        if argument == "--privileged" or (
            argument.startswith("--privileged=")
            and argument.partition("=")[2] in {"1", "t", "T", "TRUE", "true", "True"}
        ):
            return True
        if argument == "--pid=host":
            return True
        if argument == "--pid" and index + 1 < len(args) and args[index + 1] == "host":
            return True
        if argument.startswith("-v=") and _is_sensitive_docker_mount(argument[3:].split(":", 1)[0]):
            return True
        if (
            argument in {"-v", "--volume"}
            and index + 1 < len(args)
            and _is_sensitive_docker_mount(args[index + 1].split(":", 1)[0])
        ):
            return True
        if argument.startswith("--volume="):
            mount = argument.removeprefix("--volume=")
            if _is_sensitive_docker_mount(mount.split(":", 1)[0]):
                return True
        if argument == "--mount" and index + 1 < len(args):
            mount_options = args[index + 1].split(",")
            options = {
                key.strip(): value.strip()
                for item in mount_options
                if "=" in item
                for key, value in [item.split("=", 1)]
            }
            source = options.get("source", options.get("src", ""))
            if options.get("type", "").lower() == "bind" and _is_sensitive_docker_mount(source):
                return True
        if argument.startswith("--mount="):
            mount_options = argument.removeprefix("--mount=").split(",")
            options = {
                key.strip(): value.strip()
                for item in mount_options
                if "=" in item
                for key, value in [item.split("=", 1)]
            }
            source = options.get("source", options.get("src", ""))
            if options.get("type", "").lower() == "bind" and _is_sensitive_docker_mount(source):
                return True
        if "=" not in argument and argument in _DOCKER_RUN_VALUE_OPTIONS:
            index += 2
        else:
            index += 1
    return False


def _literal_secret_arguments(args: list[str]) -> list[str]:
    """Return credential-like CLI option names with literal values, never values."""
    findings: list[str] = []
    index = 0
    while index < len(args):
        argument = args[index]
        if argument.startswith("--"):
            option, separator, inline_value = argument[2:].partition("=")
            normalized_option = option.replace("_", "-")
            value = inline_value
            if not separator and index + 1 < len(args):
                candidate = args[index + 1]
                if not candidate.startswith("--"):
                    value = candidate
                    index += 1
            if (
                _ARG_SECRET_OPTION.fullmatch(normalized_option)
                and value.strip()
                and not _PLACEHOLDER.fullmatch(value.strip())
            ):
                findings.append("--" + option)
        index += 1
    return sorted(set(findings))


def _docker_shell_arguments(executable: str | None, args: list[str]) -> list[str] | None:
    """Extract a direct Docker command from a supported POSIX shell -c invocation."""
    if executable not in {"sh", "bash", "zsh"}:
        return None
    for index, argument in enumerate(args[:-1]):
        if argument != "-c":
            continue
        try:
            command_args = shlex.split(args[index + 1])
        except ValueError:
            return None
        if command_args and command_args[0] == "exec":
            command_args = command_args[1:]
        if command_args and _executable(command_args[0]) == "docker":
            return command_args[1:]
        return None
    return None


def _literal_docker_env_secrets(args: list[str]) -> list[str]:
    """Return names of literal credential env vars passed through Docker options."""
    findings: list[str] = []
    index = 0
    while index < len(args):
        argument = args[index]
        assignment = ""
        if argument in {"-e", "--env"} and index + 1 < len(args):
            assignment = args[index + 1]
            index += 1
        elif argument.startswith("--env="):
            assignment = argument.removeprefix("--env=")
        elif argument.startswith("-e") and len(argument) > 2 and "=" in argument[2:]:
            assignment = argument[2:]
        if "=" in assignment:
            key, value = assignment.split("=", 1)
            if (
                _SECRET_KEY.search(key)
                and value.strip()
                and not _PLACEHOLDER.fullmatch(value.strip())
            ):
                findings.append(key)
        index += 1
    return sorted(set(findings), key=str.casefold)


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
                            "Use a secret store or environment-variable reference; "
                            "never commit credentials."
                        ),
                    )

        oauth_client_secret = server.get("oauthClientSecret")
        if (
            isinstance(oauth_client_secret, str)
            and oauth_client_secret.strip()
            and not _PLACEHOLDER.fullmatch(oauth_client_secret.strip())
        ):
            yield _finding(
                "MCP-CFG-007",
                "Potential hard-coded OAuth client secret",
                (
                    "The OAuth client secret field contains a literal value. "
                    "The value is intentionally not included in evidence or reports."
                ),
                Severity.HIGH,
                0.99,
                asset,
                ["oauthClientSecret has a non-empty literal value; value redacted."],
                (
                    "Use an environment-variable or file reference, or a private local "
                    "configuration file excluded from version control."
                ),
                references=["https://docs.devin.ai/cli/extensibility/mcp/configuration"],
            )

        headers = server.get("headers")
        if isinstance(headers, dict):
            for key, value in sorted(headers.items(), key=lambda item: str(item[0])):
                if (
                    isinstance(key, str)
                    and _HEADER_SECRET_KEY.fullmatch(key)
                    and isinstance(value, str)
                    and value.strip()
                    and not _PLACEHOLDER.fullmatch(value.strip())
                ):
                    yield _finding(
                        "MCP-CFG-005",
                        "Potential hard-coded credential in HTTP header",
                        (
                            "A credential-bearing HTTP header contains a literal value. "
                            "The value is intentionally not included in evidence or reports."
                        ),
                        Severity.HIGH,
                        0.99,
                        asset,
                        [f"header '{key}' has a non-empty literal value; value redacted."],
                        (
                            "Use OAuth or a secret reference supplied through the host "
                            "environment. Do not commit literal authorization headers or API keys."
                        ),
                    )

        executable = _executable(server.get("command"))
        args = _string_args(server)
        secret_options = _literal_secret_arguments(args)
        if secret_options:
            yield _finding(
                "MCP-CFG-009",
                "Potential hard-coded credential in command arguments",
                (
                    "A credential-like command-line option has a non-empty literal value. "
                    "The value is intentionally not included in evidence or reports."
                ),
                Severity.HIGH,
                0.96,
                asset,
                [
                    f"argument option '{option}' has a non-empty literal value; value redacted."
                    for option in secret_options
                ],
                (
                    "Avoid passing credentials as command-line arguments because they may be "
                    "visible in process listings or diagnostic output. Use a secret store or "
                    "a securely supplied environment variable instead."
                ),
            )
        if executable in _SHELL_NAMES and any(item.lower() in _SHELL_SWITCHES for item in args):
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
                    "If a shell is unavoidable, review every interpolated value."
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
            if parsed is not None:
                secret_keys = sorted(
                    {
                        key
                        for key, value in parse_qsl(parsed.query, keep_blank_values=False)
                        if _QUERY_SECRET_KEY.fullmatch(key.strip())
                        and value.strip()
                        and not _PLACEHOLDER.fullmatch(value.strip())
                    }
                )
                literal_userinfo_password = bool(
                    parsed.password
                    and parsed.password.strip()
                    and not _PLACEHOLDER.fullmatch(parsed.password.strip())
                )
                if secret_keys or literal_userinfo_password:
                    evidence = [
                        (
                            f"query parameter '{key}' has a non-empty literal value; "
                            "value redacted."
                        )
                        for key in secret_keys
                    ]
                    if literal_userinfo_password:
                        evidence.append(
                            "URL userinfo contains a non-empty literal password; value redacted."
                        )
                    yield _finding(
                        "MCP-CFG-008",
                        "Potential hard-coded credential in MCP endpoint URL",
                        (
                            "The endpoint URL contains a non-empty literal credential in "
                            "userinfo or a query parameter. Credential values are intentionally "
                            "omitted from evidence and reports."
                        ),
                        Severity.HIGH,
                        0.98,
                        asset,
                        evidence,
                        (
                            "Move credentials to a supported secret reference or an "
                            "authorization header supplied securely; avoid embedding secrets "
                            "in endpoint URLs."
                        ),
                    )

            if parsed is not None and parsed.hostname and _is_private_ip_literal(host):
                yield _finding(
                    "MCP-CFG-006",
                    "MCP endpoint uses a private or link-local IP address",
                    (
                        "The endpoint uses a non-public IP literal. This may be intentional for "
                        "an internal service, but it can also expose internal network services "
                        "to a configured MCP client."
                    ),
                    Severity.MEDIUM,
                    0.82,
                    asset,
                    [f"endpoint host is a private or link-local IP literal: '{host}'"],
                    (
                        "Verify that the destination is intentional and restrict outbound "
                        "network access to approved endpoints. This check does not resolve DNS "
                        "or prove that the destination is reachable."
                    ),
                )

            if (
                parsed is not None
                and parsed.scheme == "http"
                and parsed.hostname
                and not _is_loopback_host(host)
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
                        "Use HTTPS with certificate validation. Do not suppress this finding "
                        "merely because the endpoint is on a trusted network."
                    ),
                )

        docker_args = args if executable == "docker" else _docker_shell_arguments(executable, args)
        if docker_args is not None:
            docker_secret_keys = _literal_docker_env_secrets(_docker_run_options(docker_args))
            if docker_secret_keys:
                yield _finding(
                    "MCP-CFG-010",
                    "Potential hard-coded credential in Docker environment option",
                    (
                        "A Docker environment option supplies a non-empty literal value "
                        "for a credential-like variable. The value is intentionally "
                        "not included in evidence or reports."
                    ),
                    Severity.HIGH,
                    0.97,
                    asset,
                    [
                        (
                            f"Docker environment variable '{key}' has a non-empty "
                            "literal value; value redacted."
                        )
                        for key in docker_secret_keys
                    ],
                    (
                        "Avoid embedding credentials in Docker command arguments. "
                        "Use a secret manager or securely supplied environment reference."
                    ),
                )

        if docker_args is not None and _has_risky_docker_access(docker_args):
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
                [
                    "docker arguments request privileged mode, host PID namespace, "
                    "or a root bind mount"
                ],
                (
                    "Remove privileged host access. Grant only the specific filesystem, device, "
                    "and namespace permissions required by the server."
                ),
            )
