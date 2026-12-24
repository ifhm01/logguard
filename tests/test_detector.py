"""Unit tests for LogGuard parsing and detection logic."""

from __future__ import annotations

from pathlib import Path

import pytest

from logguard.detector import (
    Severity,
    detect_login_after_failures,
    detect_ssh_bruteforce,
    detect_suspicious_paths,
    detect_web_scanning,
    run_access_detections,
    run_auth_detections,
)
from logguard.parser import (
    parse_access_line,
    parse_auth_line,
    parse_file,
)

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


# --- Parser tests ------------------------------------------------------------


def test_parse_auth_failed_password() -> None:
    line = (
        "Mar 12 06:10:02 web01 sshd[2200]: Failed password for root "
        "from 203.0.113.77 port 60122 ssh2"
    )
    event = parse_auth_line(line)
    assert event is not None
    assert event.event_type == "Failed password"
    assert event.username == "root"
    assert event.source_ip == "203.0.113.77"


def test_parse_auth_accepted_and_invalid() -> None:
    accepted = parse_auth_line(
        "Mar 12 06:01:11 web01 sshd[2011]: Accepted password for deploy "
        "from 192.168.1.42 port 51222 ssh2"
    )
    assert accepted is not None and accepted.event_type == "Accepted password"

    invalid = parse_auth_line(
        "Mar 12 06:10:15 web01 sshd[2200]: Invalid user admin from 203.0.113.77 port 60136"
    )
    assert invalid is not None and invalid.event_type == "Invalid user"
    assert invalid.username == "admin"


def test_parse_access_line() -> None:
    line = (
        '203.0.113.200 - - [12/Mar/2024:08:05:00 +0000] '
        '"GET /wp-admin HTTP/1.1" 404 0 "-" "sqlmap/1.7"'
    )
    event = parse_access_line(line)
    assert event is not None
    assert event.source_ip == "203.0.113.200"
    assert event.method == "GET"
    assert event.path == "/wp-admin"
    assert event.status == 404


def test_malformed_lines_return_none() -> None:
    assert parse_auth_line("this is not a valid auth line") is None
    assert parse_access_line("garbage :: not a request") is None


def test_parse_file_counts_skipped_lines(tmp_path: Path) -> None:
    content = (
        "Mar 12 06:10:02 web01 sshd[2200]: Failed password for root "
        "from 203.0.113.77 port 60122 ssh2\n"
        "this is a malformed line\n"
        "\n"  # blank line should be ignored, not counted
        "<<< corrupted entry\n"
    )
    log = tmp_path / "auth.log"
    log.write_text(content, encoding="utf-8")

    result = parse_file(log, "auth")
    assert result.total_lines == 3  # blank line excluded
    assert result.skipped_lines == 2
    assert len(result.auth_events) == 1


def test_parse_file_rejects_unknown_type(tmp_path: Path) -> None:
    log = tmp_path / "x.log"
    log.write_text("whatever\n", encoding="utf-8")
    with pytest.raises(ValueError):
        parse_file(log, "bogus")


# --- Detection tests ---------------------------------------------------------


def _auth_events():
    return parse_file(SAMPLES / "sample_auth.log", "auth").auth_events


def _access_events():
    return parse_file(SAMPLES / "sample_access.log", "access").access_events


def test_bruteforce_flagged_above_threshold() -> None:
    alerts = detect_ssh_bruteforce(_auth_events(), threshold=5)
    flagged_ips = {a.source_ip for a in alerts}
    assert "203.0.113.77" in flagged_ips
    for alert in alerts:
        assert alert.severity == Severity.HIGH
        assert alert.count >= 5


def test_bruteforce_not_flagged_below_threshold() -> None:
    alerts = detect_ssh_bruteforce(_auth_events(), threshold=5)
    flagged_ips = {a.source_ip for a in alerts}
    # 192.0.2.55 has only a few failures; should not trip a threshold of 5.
    assert "192.0.2.55" not in flagged_ips


def test_threshold_is_respected() -> None:
    low = detect_ssh_bruteforce(_auth_events(), threshold=2)
    high = detect_ssh_bruteforce(_auth_events(), threshold=50)
    assert len(low) >= len(high)
    assert len(high) == 0


def test_successful_login_after_failures() -> None:
    alerts = detect_login_after_failures(_auth_events())
    flagged_ips = {a.source_ip for a in alerts}
    # 198.51.100.23 has failed logins then an accepted login for deploy.
    assert "198.51.100.23" in flagged_ips
    for alert in alerts:
        assert alert.severity == Severity.HIGH


def test_web_scanning_flagged() -> None:
    alerts = detect_web_scanning(_access_events(), threshold=5)
    flagged_ips = {a.source_ip for a in alerts}
    assert "203.0.113.200" in flagged_ips
    assert "88.77.66.55" in flagged_ips
    # A normal client with few 404s should not be flagged.
    assert "192.168.1.10" not in flagged_ips


def test_suspicious_paths_detected() -> None:
    alerts = detect_suspicious_paths(_access_events())
    flagged_ips = {a.source_ip for a in alerts}
    assert "203.0.113.200" in flagged_ips
    # Ensure a concrete probe path was captured in the details.
    scanner_alert = next(a for a in alerts if a.source_ip == "203.0.113.200")
    joined = " ".join(scanner_alert.details).lower()
    assert any(marker in joined for marker in ("/wp-admin", "/.env", "/phpmyadmin"))


def test_malformed_lines_handled_in_samples() -> None:
    result = parse_file(SAMPLES / "sample_auth.log", "auth")
    assert result.skipped_lines >= 2
    assert len(result.auth_events) > 0


def test_run_auth_detections_sorted_by_severity() -> None:
    alerts = run_auth_detections(_auth_events(), threshold=5)
    severities = [int(a.severity) for a in alerts]
    assert severities == sorted(severities, reverse=True)


def test_run_access_detections_produces_alerts() -> None:
    alerts = run_access_detections(_access_events(), threshold=5)
    assert len(alerts) > 0
    rules = {a.rule for a in alerts}
    assert "Web Directory Scanning" in rules
    assert "Suspicious Path Probe" in rules
