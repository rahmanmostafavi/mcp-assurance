"""Command-line entry point."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import typer
from rich.console import Console

from mcp_assurance import __version__
from mcp_assurance.config import ConfigParseError
from mcp_assurance.discovery import discover_config_paths
from mcp_assurance.inventory import (
    build_snapshot,
    diff_snapshots,
    load_manifest,
    load_snapshot,
)
from mcp_assurance.live_probe import (
    SUPPORTED_PROTOCOL_VERSIONS,
    LiveProbeError,
    run_read_only_probe,
)
from mcp_assurance.policy import PolicyParseError, load_policy
from mcp_assurance.protocol import TranscriptParseError, load_transcript, validate_transcript
from mcp_assurance.reporting import to_html, to_protocol_sarif, to_protocol_text, to_sarif
from mcp_assurance.scanner import scan_file

app = typer.Typer(
    name="mcp-assurance",
    help="Security assessment and protocol testing for MCP environments.",
    no_args_is_help=True,
)
console = Console()
_CONFIG_ARGUMENT = typer.Argument(..., exists=True, dir_okay=False, readable=True)
_OUTPUT_OPTION = typer.Option(None, "--output", "-o", help="Write JSON report to this path.")
_POLICY_OPTION = typer.Option(
    None,
    "--policy",
    exists=True,
    dir_okay=False,
    readable=True,
    help="Load a versioned JSON scan policy file.",
)
_WORKSPACE_OPTION = typer.Option(
    None,
    "--workspace",
    "-w",
    exists=True,
    file_okay=False,
    dir_okay=True,
    help="Also inspect documented workspace-level MCP configuration locations.",
)
_TRANSCRIPT_ARGUMENT = typer.Argument(
    ...,
    exists=True,
    dir_okay=False,
    readable=True,
)
_BEFORE_ARGUMENT = typer.Argument(..., exists=True, dir_okay=False, readable=True)
_AFTER_ARGUMENT = typer.Argument(..., exists=True, dir_okay=False, readable=True)
_ALLOWED_HOSTS_OPTION = typer.Option(
    [],
    "--allow-host",
    help="Exact authorized hostname; repeat for multiple hosts. Wildcards are not supported.",
)
_PROBE_TIMEOUT_OPTION = typer.Option(5.0, "--timeout", min=0.1, max=30.0)
_PROTOCOL_VERSION_OPTION = typer.Option(
    "2025-11-25",
    "--protocol-version",
    help="MCP revision: 2025-11-25 or 2026-07-28 (stateless).",
)
_MAX_PROBE_RESPONSE_OPTION = typer.Option(1_048_576, "--max-response-bytes", min=1, max=1_048_576)
_HOME_OPTION = typer.Option(
    None,
    "--home",
    exists=True,
    file_okay=False,
    dir_okay=True,
    help="Override the home directory used to construct user-level locations.",
)


@app.callback()
def main() -> None:
    """MCP Assurance command-line tools."""


@app.command()
def version() -> None:
    """Show the installed MCP Assurance version."""
    console.print(f"MCP Assurance [bold cyan]{__version__}[/bold cyan]")


@app.command()
def scan(
    config: Path = _CONFIG_ARGUMENT,
    output: Path | None = _OUTPUT_OPTION,
    report_format: str = typer.Option(
        "json",
        "--format",
        help="Report format: json, sarif, or html.",
        case_sensitive=False,
    ),
    fail_on_severity: str | None = typer.Option(
        None,
        "--fail-on-severity",
        help="Exit with code 1 when findings meet or exceed a severity threshold.",
        case_sensitive=False,
    ),
    policy_file: Path | None = _POLICY_OPTION,
) -> None:
    """Statically assess one MCP JSON configuration file."""
    normalized_format = report_format.lower()
    severity_order = ["info", "low", "medium", "high", "critical"]
    threshold = fail_on_severity.lower() if fail_on_severity else None
    if threshold is not None and threshold not in severity_order:
        console.print(
            "[red]Invalid severity threshold. Choose info, low, medium, high, or critical.[/red]"
        )
        raise typer.Exit(code=2)

    if threshold is not None and policy_file is not None:
        console.print("[red]Use either --policy or --fail-on-severity, not both.[/red]")
        raise typer.Exit(code=2)

    policy = None
    if policy_file is not None:
        try:
            policy = load_policy(policy_file)
        except PolicyParseError as exc:
            console.print(f"[red]Policy error:[/red] {exc}")
            raise typer.Exit(code=2) from exc
        threshold = policy.fail_on_severity.value if policy.fail_on_severity else None

    if normalized_format not in {"json", "sarif", "html"}:
        console.print("[red]Unsupported report format. Choose 'json', 'sarif', or 'html'.[/red]")
        raise typer.Exit(code=2)

    try:
        result = scan_file(config)
    except ConfigParseError as exc:
        console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if normalized_format == "html":
        report = to_html(result)
    else:
        if normalized_format == "sarif":
            payload = to_sarif(result)
        else:
            payload = result.model_dump(mode="json")
        report = json.dumps(payload, indent=2, ensure_ascii=False)
    if output is not None:
        try:
            output.write_text(report + "\n", encoding="utf-8")
        except OSError as exc:
            console.print(f"[red]Cannot write report:[/red] {exc}")
            raise typer.Exit(code=2) from exc
        console.print(f"{normalized_format.upper()} report written to {output}")
    else:
        typer.echo(report)

    threshold_index = severity_order.index(threshold) if threshold is not None else None
    blocked_rule_ids = set(policy.fail_on_rule_ids) if policy is not None else set()
    blocking = [
        finding
        for finding in result.findings
        if finding.rule_id in blocked_rule_ids
        or (
            threshold_index is not None
            and severity_order.index(finding.severity.value) >= threshold_index
        )
    ]
    if blocking:
        console.print(
            f"[red]Policy gate failed:[/red] {len(blocking)} finding(s) matched the scan policy."
        )
        raise typer.Exit(code=1)


@app.command("protocol-probe")
def protocol_probe(
    endpoint: str = typer.Argument(..., help="HTTPS MCP Streamable HTTP endpoint to probe."),
    allow_network: bool = typer.Option(
        False,
        "--allow-network",
        help="Explicitly acknowledge that this command sends network requests.",
    ),
    allowed_hosts: list[str] = _ALLOWED_HOSTS_OPTION,
    timeout: float = _PROBE_TIMEOUT_OPTION,
    max_response_bytes: int = _MAX_PROBE_RESPONSE_OPTION,
    protocol_version: str = _PROTOCOL_VERSION_OPTION,
    bearer_token_env: str | None = typer.Option(
        None,
        "--bearer-token-env",
        help="Read a bearer token from this environment variable (explicit opt-in).",
    ),
) -> None:
    """Run an explicitly authorized, read-only HTTPS MCP protocol probe."""
    if not allow_network:
        console.print("[red]Network access is disabled. Pass --allow-network to proceed.[/red]")
        raise typer.Exit(code=2)
    if not allowed_hosts:
        console.print("[red]At least one exact --allow-host value is required.[/red]")
        raise typer.Exit(code=2)
    if protocol_version not in SUPPORTED_PROTOCOL_VERSIONS:
        console.print("[red]Unsupported protocol version. Choose 2025-11-25 or 2026-07-28.[/red]")
        raise typer.Exit(code=2)
    bearer_token = None
    if bearer_token_env is not None:
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", bearer_token_env) is None:
            console.print("[red]Bearer token environment variable name is invalid.[/red]")
            raise typer.Exit(code=2)
        bearer_token = os.environ.get(bearer_token_env)
        if not bearer_token:
            console.print(
                "[red]The requested bearer token environment variable is unset or empty.[/red]"
            )
            raise typer.Exit(code=2)
    methods = (
        "server/discover and tools/list only"
        if protocol_version == "2026-07-28"
        else "initialize, notifications/initialized, tools/list, and session DELETE when assigned"
    )
    auth_disclosure = (
        " A bearer Authorization header will be sent."
        if bearer_token is not None
        else " No authorization header will be sent."
    )
    console.print(
        f"[yellow]Network disclosure:[/yellow] sending {methods}. "
        f"No tools will be invoked.{auth_disclosure}"
    )
    try:
        report = run_read_only_probe(
            endpoint,
            tuple(allowed_hosts),
            timeout=timeout,
            max_response_bytes=max_response_bytes,
            protocol_version=protocol_version,
            bearer_token=bearer_token,
        )
    except LiveProbeError as exc:
        console.print(f"[red]Protocol probe failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    typer.echo(json.dumps(report, indent=2, ensure_ascii=False))


@app.command("protocol-validate")
def protocol_validate(
    transcript: Path = _TRANSCRIPT_ARGUMENT,
    output: Path | None = _OUTPUT_OPTION,
    report_format: str = typer.Option(
        "json",
        "--format",
        help="Report format: json, sarif, or text.",
    ),
) -> None:
    """Validate an offline MCP JSON-RPC transcript without connecting to a server."""
    normalized_format = report_format.lower()
    if normalized_format not in {"json", "sarif", "text"}:
        console.print(
            "[red]Unsupported protocol report format. Choose 'json', 'sarif', or 'text'.[/red]"
        )
        raise typer.Exit(code=2)

    try:
        result = validate_transcript(load_transcript(transcript))
    except TranscriptParseError as exc:
        console.print(f"[red]Transcript error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if normalized_format == "text":
        report = to_protocol_text(result)
    else:
        if normalized_format == "sarif":
            payload = to_protocol_sarif(result, target=transcript.as_posix())
        else:
            payload = result.model_dump(mode="json")
        report = json.dumps(payload, indent=2, ensure_ascii=False)
    if output is not None:
        try:
            output.write_text(report + "\n", encoding="utf-8")
        except OSError as exc:
            console.print(f"[red]Cannot write protocol report:[/red] {exc}")
            raise typer.Exit(code=2) from exc
        console.print(f"{normalized_format.upper()} protocol report written to {output}")
    else:
        typer.echo(report)

    if not result.valid:
        console.print(
            f"[red]Protocol validation failed:[/red] {len(result.issues)} issue(s) detected."
        )
        raise typer.Exit(code=1)


@app.command()
def discover(
    workspace: Path | None = _WORKSPACE_OPTION,
    home: Path | None = _HOME_OPTION,
) -> None:
    """Find and statically assess MCP configs in documented client locations."""
    search_home = home or Path.home()
    try:
        candidates = discover_config_paths(search_home, platform=sys.platform, workspace=workspace)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc

    if not candidates:
        console.print("No supported MCP configuration files found.")
        return

    for client, path in candidates:
        console.print(f"\\n[bold]{client}[/bold] — {path}")
        try:
            result = scan_file(path)
        except ConfigParseError as exc:
            console.print(f"[yellow]Skipped:[/yellow] {exc}")
            continue
        typer.echo(json.dumps(result.model_dump(mode="json"), indent=2, ensure_ascii=False))


@app.command()
def inventory(
    manifest: Path = _CONFIG_ARGUMENT,
    output: Path | None = _OUTPUT_OPTION,
) -> None:
    """Build an offline, deterministic inventory snapshot from a JSON manifest."""
    try:
        snapshot = build_snapshot(load_manifest(manifest))
    except ValueError as exc:
        console.print(f"[red]Inventory error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    report = json.dumps(snapshot.model_dump(mode="json"), indent=2, ensure_ascii=False)
    if output is not None:
        try:
            output.write_text(report + "\n", encoding="utf-8")
        except OSError as exc:
            console.print(f"[red]Cannot write snapshot:[/red] {exc}")
            raise typer.Exit(code=2) from exc
        console.print(f"Inventory snapshot written to {output}")
    else:
        typer.echo(report)


@app.command()
def diff(
    before: Path = _BEFORE_ARGUMENT,
    after: Path = _AFTER_ARGUMENT,
    output: Path | None = _OUTPUT_OPTION,
    fail_on_drift: bool = typer.Option(
        False,
        "--fail-on-drift",
        help="Exit with code 1 when the comparison detects any drift (CI security gate).",
    ),
) -> None:
    """Compare two inventory snapshots and report explainable drift."""
    try:
        result = diff_snapshots(load_snapshot(before), load_snapshot(after))
    except ValueError as exc:
        console.print(f"[red]Inventory diff error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    report = json.dumps(result.model_dump(mode="json"), indent=2, ensure_ascii=False)
    if output is not None:
        try:
            output.write_text(report + "\n", encoding="utf-8")
        except OSError as exc:
            console.print(f"[red]Cannot write diff:[/red] {exc}")
            raise typer.Exit(code=2) from exc
        console.print(f"Inventory diff written to {output}")
    else:
        typer.echo(report)

    if result.has_drift:
        console.print(
            "[yellow]Drift is a change indicator, not proof of malicious activity. "
            "Review the changed assets and fields before taking action.[/yellow]"
        )

    if fail_on_drift and result.has_drift:
        console.print("[red]Drift detected; failing because --fail-on-drift is enabled.[/red]")
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
