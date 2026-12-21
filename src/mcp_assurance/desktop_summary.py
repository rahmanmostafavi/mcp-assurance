"""Formatting helpers for desktop assessment summaries."""


def format_findings_summary(
    checks_run: int,
    total_findings: int,
    visible_findings: int,
) -> str:
    """Format the assessment totals and the currently visible finding count."""
    finding_label = "finding" if total_findings == 1 else "findings"
    return (
        f"{checks_run} checks · {total_findings} {finding_label} · "
        f"showing {visible_findings}"
    )
