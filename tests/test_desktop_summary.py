from mcp_assurance.desktop_summary import format_findings_summary


def test_summary_includes_total_and_visible_findings() -> None:
    assert format_findings_summary(42, 7, 2) == "42 checks · 7 findings · showing 2"


def test_summary_uses_singular_finding() -> None:
    assert format_findings_summary(42, 1, 1) == "42 checks · 1 finding · showing 1"


def test_summary_handles_no_findings() -> None:
    assert format_findings_summary(42, 0, 0) == "42 checks · 0 findings · showing 0"
