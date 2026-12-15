"""Command-line entry point."""

from __future__ import annotations

import typer
from rich.console import Console

from mcp_assurance import __version__

app = typer.Typer(
    name="mcp-assurance",
    help="Security assessment and protocol testing for MCP environments.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def version() -> None:
    """Show the installed MCP Assurance version."""
    console.print(f"MCP Assurance [bold cyan]{__version__}[/bold cyan]")


if __name__ == "__main__":
    app()
