"""Reporting for LogGuard: rich terminal output and Markdown export.

Renders a summary panel and a severity-sorted alert table to the terminal,
and writes a structured incident report to disk.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .detector import Alert, Severity
from .parser import ParseResult

_SEVERITY_STYLE = {
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
}


def print_terminal_report(
    console: Console,
    result: ParseResult,
    alerts: list[Alert],
    log_type: str,
) -> None:
    """Print a summary panel and an alert table to the terminal."""
    summary = (
        f"[bold]Log type:[/bold] {log_type}\n"
        f"[bold]Lines parsed:[/bold] {result.total_lines}\n"
        f"[bold]Lines skipped (malformed):[/bold] {result.skipped_lines}\n"
        f"[bold]Total alerts:[/bold] {len(alerts)}"
    )
    panel_style = "red" if alerts else "green"
    console.print(Panel(summary, title="LogGuard Summary", border_style=panel_style))

    if not alerts:
        console.print("[green]No suspicious activity detected.[/green]")
        return

    table = Table(title="Flagged Activity", show_lines=False, header_style="bold magenta")
    table.add_column("Severity", justify="center")
    table.add_column("Rule")
    table.add_column("Source IP", style="cyan")
    table.add_column("Count", justify="right")
    table.add_column("Detail")

    for alert in alerts:
        style = _SEVERITY_STYLE.get(alert.severity, "white")
        detail = alert.description
        if alert.details:
            detail += "\n" + ", ".join(alert.details)
        table.add_row(
            f"[{style}]{alert.severity}[/{style}]",
            alert.rule,
            alert.source_ip,
            str(alert.count),
            detail,
        )

    console.print(table)


def _top_attacking_ips(alerts: list[Alert], limit: int = 10) -> list[tuple[str, int, int]]:
    """Aggregate alerts per IP into (ip, total_count, max_severity) tuples."""
    agg: dict[str, list[int]] = {}
    for alert in alerts:
        count, sev = agg.setdefault(alert.source_ip, [0, 0])
        agg[alert.source_ip] = [count + alert.count, max(sev, int(alert.severity))]
    rows = [(ip, vals[0], vals[1]) for ip, vals in agg.items()]
    rows.sort(key=lambda r: (-r[2], -r[1]))
    return rows[:limit]


def build_markdown_report(
    result: ParseResult,
    alerts: list[Alert],
    log_type: str,
    source_file: str,
) -> str:
    """Build the full Markdown incident report as a string."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    high_alerts = [a for a in alerts if a.severity == Severity.HIGH]
    top_ips = _top_attacking_ips(alerts)

    lines: list[str] = []
    lines.append("# LogGuard Incident Report")
    lines.append("")
    lines.append(f"- **Generated:** {now}")
    lines.append(f"- **Source file:** `{source_file}`")
    lines.append(f"- **Log type:** {log_type}")
    lines.append("")

    # Executive Summary
    lines.append("## Executive Summary")
    lines.append("")
    lines.append(f"- Lines parsed: **{result.total_lines}**")
    lines.append(f"- Lines skipped (malformed/unmatched): **{result.skipped_lines}**")
    lines.append(f"- Total alerts raised: **{len(alerts)}**")
    lines.append(f"- High-severity alerts: **{len(high_alerts)}**")
    lines.append("")
    if alerts:
        lines.append(
            "LogGuard detected suspicious activity in the analyzed log. "
            "Review the flagged source IPs below and correlate with other "
            "telemetry before taking action."
        )
    else:
        lines.append("No suspicious activity was detected in the analyzed log.")
    lines.append("")

    # Top Attacking IPs
    lines.append("## Top Attacking IPs")
    lines.append("")
    if top_ips:
        lines.append("| Source IP | Events | Max Severity |")
        lines.append("| --- | ---: | --- |")
        for ip, count, sev in top_ips:
            lines.append(f"| `{ip}` | {count} | {Severity(sev)} |")
    else:
        lines.append("_None._")
    lines.append("")

    # High-Severity Alerts
    lines.append("## High-Severity Alerts")
    lines.append("")
    if high_alerts:
        for alert in high_alerts:
            lines.append(f"- **{alert.rule}** — `{alert.source_ip}`: {alert.description}")
            for detail in alert.details:
                lines.append(f"  - `{detail}`")
    else:
        lines.append("_None._")
    lines.append("")

    # All Alerts
    lines.append("## All Alerts")
    lines.append("")
    if alerts:
        lines.append("| Severity | Rule | Source IP | Count | Description |")
        lines.append("| --- | --- | --- | ---: | --- |")
        for alert in alerts:
            desc = alert.description.replace("|", "\\|")
            lines.append(
                f"| {alert.severity} | {alert.rule} | `{alert.source_ip}` "
                f"| {alert.count} | {desc} |"
            )
    else:
        lines.append("_None._")
    lines.append("")

    # Recommended Next Steps
    lines.append("## Recommended Next Steps")
    lines.append("")
    lines.extend(_recommendations(alerts, log_type))
    lines.append("")

    return "\n".join(lines)


def _recommendations(alerts: list[Alert], log_type: str) -> list[str]:
    """Return context-aware remediation bullet points."""
    recs: list[str] = []
    rules = {a.rule for a in alerts}

    if "SSH Brute-Force" in rules or "Successful Login After Failures" in rules:
        recs.append("- Block or rate-limit the offending source IPs at the firewall.")
        recs.append("- Enforce key-based SSH authentication and disable password login.")
        recs.append("- Deploy `fail2ban` or equivalent to auto-ban repeated failures.")
    if "Successful Login After Failures" in rules:
        recs.append(
            "- **Investigate the accepted logins urgently**: reset affected "
            "credentials and audit account activity for signs of compromise."
        )
    if "Web Directory Scanning" in rules or "Suspicious Path Probe" in rules:
        recs.append("- Add WAF rules to block known probe paths and scanner signatures.")
        recs.append("- Ensure sensitive files (`.env`, `.git`) are not web-accessible.")
    if not recs:
        recs.append("- No action required. Continue routine monitoring.")

    recs.append("- Retain this log and report as evidence for incident tracking.")
    return recs


def write_markdown_report(path: str | Path, content: str) -> Path:
    """Write the Markdown report to disk and return the resolved path."""
    out_path = Path(path)
    out_path.write_text(content, encoding="utf-8")
    return out_path
