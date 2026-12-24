# LogGuard

A clean, modular Python CLI tool for **defensive** log analysis and
brute-force detection. LogGuard parses messy SSH auth logs and web access logs
**completely offline**, detects suspicious attack patterns, prints a
color-coded terminal summary, and exports a structured Markdown incident
report. It is built for SOC triage and as a portfolio demonstration.

> LogGuard performs **only defensive, offline log analysis**. It has no
> scanning, exploitation, or offensive capability.

## Features

- **SSH auth log parsing** — failed passwords, accepted logins, invalid users.
- **Web access log parsing** — Common / Combined Log Format (IP, method, path, status).
- **Rule-based detection:**
  - SSH brute-force (IPs at/above a failed-attempt threshold)
  - Successful login after repeated failures (high severity)
  - Web directory scanning / enumeration (404/403 floods)
  - Suspicious path probes (`/wp-admin`, `/.env`, `/phpmyadmin`, `../`, and more)
- **Rich terminal output** — summary panel + severity-sorted alert table.
- **Markdown incident report** — executive summary, top attacking IPs,
  high-severity alerts, and recommended next steps.
- **Robust parsing** — malformed lines are skipped and counted, never crash.

## Requirements

- Python 3.10+
- Dependencies: `rich`, `pytest` (standard library used for everything else)

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python -m logguard.cli --file <path> --type <auth|access> [--threshold N] [--output report.md]
```

### Arguments

| Argument      | Required | Default     | Description                                  |
| ------------- | -------- | ----------- | -------------------------------------------- |
| `--file`      | yes      | —           | Path to the log file to analyze.             |
| `--type`      | yes      | —           | Log type: `auth` (SSH) or `access` (web).    |
| `--threshold` | no       | `5`         | Failed-attempt / 4xx threshold per IP.       |
| `--output`    | no       | `report.md` | Path to save the Markdown report.            |

### Examples

Analyze the sample SSH auth log:

```bash
python -m logguard.cli --file samples/sample_auth.log --type auth
```

Analyze the sample web access log with a lower threshold and custom output:

```bash
python -m logguard.cli --file samples/sample_access.log --type access --threshold 3 --output web_incident.md
```

## Project structure

```
logguard/
  __init__.py
  cli.py        # argparse entry point
  parser.py     # regex parsers for auth.log and access logs
  detector.py   # rule-based detection engine
  reporter.py   # rich terminal output + Markdown export
samples/
  sample_auth.log
  sample_access.log
tests/
  test_detector.py
requirements.txt
README.md
```

## Running the tests

```bash
pip install -r requirements.txt
pytest
```

## Detection rules

| Rule                             | Trigger                                              | Severity |
| -------------------------------- | ---------------------------------------------------- | -------- |
| SSH Brute-Force                  | `>= threshold` failed logins from one IP             | High     |
| Successful Login After Failures  | failed logins followed by an accepted login per IP   | High     |
| Web Directory Scanning           | `>= threshold` 404/403 responses from one IP         | Medium   |
| Suspicious Path Probe            | request to a known-sensitive path                    | Medium   |

## Notes

- SSH syslog lines carry no year, so timestamps assume the current year.
- "Successful login after failures" uses the event order as read from the file.
