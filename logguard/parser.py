"""Regex-based parsers for SSH auth logs and web access logs.

Each parser reads a log file line by line, extracts structured events, and
counts lines it could not match so callers can report parse quality. No line
ever raises: malformed input is skipped and tallied.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path


@dataclass
class AuthEvent:
    """A single parsed SSH authentication event."""

    timestamp: datetime | None
    event_type: str
    username: str | None
    source_ip: str
    raw: str


@dataclass
class AccessEvent:
    """A single parsed web access-log request."""

    source_ip: str
    timestamp: datetime | None
    method: str
    path: str
    status: int
    raw: str


@dataclass
class ParseResult:
    """Container for parsed events plus parse statistics."""

    auth_events: list[AuthEvent] = field(default_factory=list)
    access_events: list[AccessEvent] = field(default_factory=list)
    total_lines: int = 0
    skipped_lines: int = 0


# --- SSH auth.log patterns ---------------------------------------------------

# Syslog timestamp prefix, e.g. "Mar 12 06:12:43".
_SYSLOG_TS = r"(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"

_AUTH_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "Failed password",
        re.compile(
            rf"{_SYSLOG_TS}.*?Failed password for (?:invalid user )?"
            r"(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
        ),
    ),
    (
        "Accepted password",
        re.compile(
            rf"{_SYSLOG_TS}.*?Accepted (?:password|publickey) for "
            r"(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
        ),
    ),
    (
        "Invalid user",
        re.compile(
            rf"{_SYSLOG_TS}.*?Invalid user (?P<user>\S+) from "
            r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
        ),
    ),
]


# --- Web access log pattern (Common / Combined Log Format) -------------------

_ACCESS_PATTERN = re.compile(
    r'(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+'
    r'\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[\d.]+"\s+'
    r'(?P<status>\d{3})'
)

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def _parse_syslog_timestamp(month: str, day: str, time_str: str) -> datetime | None:
    """Build a datetime from syslog parts, defaulting to the current year.

    Syslog lines carry no year, so we assume the current year. Returns None if
    the parts cannot form a valid date.
    """
    try:
        hour, minute, second = (int(p) for p in time_str.split(":"))
        return datetime(
            year=datetime.now().year,
            month=_MONTHS[month],
            day=int(day),
            hour=hour,
            minute=minute,
            second=second,
        )
    except (KeyError, ValueError):
        return None


def _parse_clf_timestamp(ts: str) -> datetime | None:
    """Parse a Common Log Format timestamp, e.g. '12/Mar/2024:06:12:43 +0000'."""
    try:
        return datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        try:
            return datetime.strptime(ts.split()[0], "%d/%b/%Y:%H:%M:%S")
        except (ValueError, IndexError):
            return None


def parse_auth_line(line: str) -> AuthEvent | None:
    """Parse one SSH auth-log line into an AuthEvent, or None if unmatched."""
    for event_type, pattern in _AUTH_PATTERNS:
        match = pattern.search(line)
        if match:
            ts = _parse_syslog_timestamp(
                match.group("month"), match.group("day"), match.group("time")
            )
            return AuthEvent(
                timestamp=ts,
                event_type=event_type,
                username=match.group("user"),
                source_ip=match.group("ip"),
                raw=line.rstrip("\n"),
            )
    return None


def parse_access_line(line: str) -> AccessEvent | None:
    """Parse one web access-log line into an AccessEvent, or None if unmatched."""
    match = _ACCESS_PATTERN.search(line)
    if not match:
        return None
    try:
        status = int(match.group("status"))
    except ValueError:
        return None
    return AccessEvent(
        source_ip=match.group("ip"),
        timestamp=_parse_clf_timestamp(match.group("ts")),
        method=match.group("method"),
        path=match.group("path"),
        status=status,
        raw=line.rstrip("\n"),
    )


def parse_file(path: str | Path, log_type: str) -> ParseResult:
    """Parse a log file of the given type ('auth' or 'access').

    Reads the file line by line, skipping blank and unmatched lines while
    counting them. Raises ValueError for an unknown log type and lets file
    I/O errors (missing file, permissions) propagate to the caller.
    """
    if log_type not in ("auth", "access"):
        raise ValueError(f"Unknown log type: {log_type!r} (expected 'auth' or 'access')")

    result = ParseResult()
    file_path = Path(path)

    with file_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.strip():
                continue
            result.total_lines += 1

            if log_type == "auth":
                event = parse_auth_line(line)
                if event is None:
                    result.skipped_lines += 1
                else:
                    result.auth_events.append(event)
            else:
                access_event = parse_access_line(line)
                if access_event is None:
                    result.skipped_lines += 1
                else:
                    result.access_events.append(access_event)

    return result
