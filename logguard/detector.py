"""Rule-based detection engine for LogGuard.

Takes parsed events and applies defensive detection rules: SSH brute force,
successful login after failures, web enumeration (4xx floods), and probes of
known-sensitive paths. Each finding becomes an Alert with a severity.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from enum import IntEnum

from .parser import AccessEvent, AuthEvent

# Substrings that commonly appear in reconnaissance / probe requests.
SUSPICIOUS_PATH_MARKERS: tuple[str, ...] = (
    "/wp-admin",
    "/wp-login",
    "/.env",
    "/phpmyadmin",
    "/admin",
    "/etc/passwd",
    "../",
    "/.git",
    "/config",
    "/shell",
    "/xmlrpc.php",
)


class Severity(IntEnum):
    """Ordered severity levels; higher value means more serious."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3

    def __str__(self) -> str:
        return self.name


@dataclass
class Alert:
    """A single detection finding tied to a source IP."""

    rule: str
    severity: Severity
    source_ip: str
    count: int
    description: str
    details: list[str] = field(default_factory=list)


def detect_ssh_bruteforce(events: list[AuthEvent], threshold: int) -> list[Alert]:
    """Flag IPs with at least `threshold` failed SSH login attempts."""
    failures: dict[str, int] = defaultdict(int)
    for event in events:
        if event.event_type in ("Failed password", "Invalid user"):
            failures[event.source_ip] += 1

    alerts: list[Alert] = []
    for ip, count in failures.items():
        if count >= threshold:
            alerts.append(
                Alert(
                    rule="SSH Brute-Force",
                    severity=Severity.HIGH,
                    source_ip=ip,
                    count=count,
                    description=f"{count} failed login attempts (threshold {threshold})",
                )
            )
    return alerts


def detect_login_after_failures(events: list[AuthEvent], threshold: int = 1) -> list[Alert]:
    """Flag IPs that had failed logins followed by an accepted login.

    This often signals a successful brute force or credential-stuffing hit.
    The ordering is derived from the event sequence as parsed from the file.
    `threshold` is the minimum number of prior failures required to flag.
    """
    seen_failures: dict[str, int] = defaultdict(int)
    alerts: list[Alert] = []
    flagged: set[str] = set()

    for event in events:
        ip = event.source_ip
        if event.event_type in ("Failed password", "Invalid user"):
            seen_failures[ip] += 1
        elif event.event_type == "Accepted password":
            if seen_failures[ip] >= threshold and ip not in flagged:
                flagged.add(ip)
                user = event.username or "unknown"
                alerts.append(
                    Alert(
                        rule="Successful Login After Failures",
                        severity=Severity.HIGH,
                        source_ip=ip,
                        count=seen_failures[ip],
                        description=(
                            f"Accepted login for '{user}' after "
                            f"{seen_failures[ip]} failed attempt(s)"
                        ),
                    )
                )
    return alerts


def detect_web_scanning(events: list[AccessEvent], threshold: int) -> list[Alert]:
    """Flag IPs producing at least `threshold` 404/403 responses (enumeration)."""
    counts: dict[str, int] = defaultdict(int)
    for event in events:
        if event.status in (404, 403):
            counts[event.source_ip] += 1

    alerts: list[Alert] = []
    for ip, count in counts.items():
        if count >= threshold:
            alerts.append(
                Alert(
                    rule="Web Directory Scanning",
                    severity=Severity.MEDIUM,
                    source_ip=ip,
                    count=count,
                    description=f"{count} 404/403 responses (threshold {threshold})",
                )
            )
    return alerts


def detect_suspicious_paths(events: list[AccessEvent]) -> list[Alert]:
    """Flag IPs requesting known-sensitive or probe paths."""
    hits: dict[str, list[str]] = defaultdict(list)
    for event in events:
        lowered = event.path.lower()
        for marker in SUSPICIOUS_PATH_MARKERS:
            if marker in lowered:
                hits[event.source_ip].append(event.path)
                break

    alerts: list[Alert] = []
    for ip, paths in hits.items():
        unique_paths = sorted(set(paths))
        alerts.append(
            Alert(
                rule="Suspicious Path Probe",
                severity=Severity.MEDIUM,
                source_ip=ip,
                count=len(paths),
                description=f"{len(paths)} request(s) to sensitive path(s)",
                details=unique_paths[:10],
            )
        )
    return alerts


def run_auth_detections(events: list[AuthEvent], threshold: int) -> list[Alert]:
    """Run all SSH auth detection rules and return sorted alerts."""
    alerts: list[Alert] = []
    alerts.extend(detect_ssh_bruteforce(events, threshold))
    alerts.extend(detect_login_after_failures(events))
    return sort_alerts(alerts)


def run_access_detections(events: list[AccessEvent], threshold: int) -> list[Alert]:
    """Run all web access detection rules and return sorted alerts."""
    alerts: list[Alert] = []
    alerts.extend(detect_web_scanning(events, threshold))
    alerts.extend(detect_suspicious_paths(events))
    return sort_alerts(alerts)


def sort_alerts(alerts: list[Alert]) -> list[Alert]:
    """Sort alerts by severity (high first), then by count (descending)."""
    return sorted(alerts, key=lambda a: (-int(a.severity), -a.count))
