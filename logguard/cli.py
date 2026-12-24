"""Command-line entry point for LogGuard.

Parses arguments, runs the appropriate parser and detection rules, prints a
terminal summary, and writes a Markdown incident report.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from rich.console import Console

from . import __version__
from .detector import run_access_detections, run_auth_detections
from .parser import parse_file
from .reporter import (
    build_markdown_report,
    print_terminal_report,
    write_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Construct the argparse parser for the LogGuard CLI."""
    parser = argparse.ArgumentParser(
        prog="logguard",
        description="LogGuard: offline defensive log analyzer and brute-force detector.",
    )
    parser.add_argument(
        "--file", required=True, help="Path to the log file to analyze."
    )
    parser.add_argument(
        "--type",
        required=True,
        choices=["auth", "access"],
        help="Log type: 'auth' (SSH) or 'access' (web).",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed-attempt / 4xx threshold for flagging an IP (default: 5).",
    )
    parser.add_argument(
        "--output",
        default="report.md",
        help="Path to save the Markdown report (default: report.md).",
    )
    parser.add_argument(
        "--version", action="version", version=f"LogGuard {__version__}"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the LogGuard CLI. Returns a process exit code."""
    args = build_parser().parse_args(argv)
    console = Console()

    if args.threshold < 1:
        console.print("[red]Error:[/red] --threshold must be at least 1.")
        return 2

    file_path = Path(args.file)
    if not file_path.is_file():
        console.print(f"[red]Error:[/red] file not found: {file_path}")
        return 2

    try:
        result = parse_file(file_path, args.type)
    except OSError as exc:
        console.print(f"[red]Error reading file:[/red] {exc}")
        return 2

    if args.type == "auth":
        alerts = run_auth_detections(result.auth_events, args.threshold)
    else:
        alerts = run_access_detections(result.access_events, args.threshold)

    print_terminal_report(console, result, alerts, args.type)

    report = build_markdown_report(result, alerts, args.type, str(file_path))
    out_path = write_markdown_report(args.output, report)
    console.print(f"\n[green]Markdown report written to:[/green] {out_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
