# CLI Security Log Analyzer
#### Video Demo: https://youtu.be/OKk3pVooboc
## GitHub: https://github.com/pmipheta/final_project_CS50P
#### Description:

A command-line tool that parses simplified authentication logs, detects
brute-force attempts and suspicious request paths, scores the overall threat
level, and prints a table report.

## Features

- Parses log lines with regular expressions and safely skips invalid lines.
- Detects brute-force attempts by counting failed logins per source IP.
- Detects suspicious request paths using a case-insensitive blacklist.
- Scores the overall threat level as LOW, MEDIUM, or HIGH.
- Prints a readable report with `tabulate`.

## Requirements

- Python 3.10 or newer
- `tabulate`
- `pytest` (only needed to run the tests)

## Installation

```bash
python -m pip install -r requirements.txt
```

## Usage

```bash
python project.py sample.log
```

The program expects exactly one argument: the path to a log file. If the file
is missing, or if no line matches the expected format, the program prints an
error message and exits.

## Log format

Each line must follow this format:

```text
YYYY-MM-DD HH:MM:SS <ip> <SUCCESS|FAILED> user=<username> path=<path>
```

Example:

```text
2026-12-05 01:13:05 45.33.22.11 FAILED user=root path=/login
```

Lines that do not match this format are skipped safely.

## Detection rules

| Rule | Logic | Default |
|---|---|---|
| Brute force | Count `FAILED` lines per source IP. | Flag at 5 or more failures. |
| Suspicious path | Case-insensitive substring match against a blacklist. | `/.env`, `/wp-admin`, `/etc/passwd`, `select * from` |
| Threat level | HIGH if any IP has 10 or more failures or there are 3 or more suspicious hits; MEDIUM if any finding exists; otherwise LOW. | — |

## Demo

```text
File: sample.log
Lines: 10 | Parsed: 10
Threat level: HIGH

Brute force:
+-------------+------------+
| IP          |   Failures |
+=============+============+
| 45.33.22.11 |          6 |
+-------------+------------+

Suspicious paths:
+---------------------+-------------+-------------------------+---------------+
| Time                | IP          | Path                    | Matched       |
+=====================+=============+=========================+===============+
| 2026-12-05 02:00:10 | 103.21.44.8 | /.env                   | /.env         |
+---------------------+-------------+-------------------------+---------------+
| 2026-12-05 02:00:12 | 103.21.44.8 | /wp-admin               | /wp-admin     |
+---------------------+-------------+-------------------------+---------------+
| 2026-12-05 02:00:14 | 103.21.44.8 | /etc/passwd             | /etc/passwd   |
+---------------------+-------------+-------------------------+---------------+
| 2026-12-05 02:00:16 | 45.33.22.11 | /?q=SELECT * FROM users | select * from |
+---------------------+-------------+-------------------------+---------------+
```

## Files

- `project.py` — contains `main()` and the five helper functions used to
  parse logs, detect brute force, detect suspicious paths, score the threat
  level, and render the report.
- `test_project.py` — contains 22 pytest tests that exercise the parser, both
  detectors, the threat-level rules, and the report renderer.
- `requirements.txt` — lists the third-party packages needed to run the
  project and its tests.
- `sample.log` — a synthetic log file used for the demo; it contains normal
  requests, repeated failed logins, and suspicious paths.
- `README.md` — this document.

## Implementation

`project.py` is organized around small, testable functions:

| Function | Purpose |
|---|---|
| `parse_log_lines(lines)` | Convert matching log lines into dictionaries. |
| `detect_bruteforce(records, threshold=5)` | Count failures per IP and return those at or above the threshold. |
| `detect_suspicious_paths(records, blacklist=None)` | Return records whose path matches a blacklist entry. |
| `evaluate_threat_level(bruteforce_ips, suspicious_hits)` | Combine the findings into LOW, MEDIUM, or HIGH. |
| `render_report(...)` | Build the table report. |
| `main()` | Read the file, run the analysis, and print the report. |

## Design decisions

- The log format is intentionally simplified so the parser stays small,
  readable, and easy to test with regular expressions.
- Brute-force attempts are counted across the whole file rather than within a
  rolling time window. This keeps the rule easy to explain; the trade-off is
  documented in the limitations.
- Each parsed record is stored as a plain dictionary instead of a custom
  class. This keeps the data easy to inspect, compare in tests, and extend.
- Suspicious paths use case-insensitive substring matching. It is simple and
  predictable, although it can produce false positives for unusual paths.
- The thresholds were chosen so the sample log demonstrates all three threat
  levels. The brute-force threshold can also be changed by passing a different
  value to `detect_bruteforce`.

## Testing

```bash
python -m pytest -q
```

Expected result:

```text
22 passed
```

The tests cover parsing (including paths with spaces), brute-force boundaries
(4 versus 5 failures), case-insensitive path matching, threat-level boundaries
(9 versus 10 failures and 2 versus 3 hits), and report rendering with and
without findings.

## Project structure

```text
final_project/
├── project.py
├── test_project.py
├── requirements.txt
├── sample.log
└── README.md
```

## Limitations

- Counts failures across the entire file; there is no time window.
- Supports only the simplified log format described above.
- Uses substring matching; URL-encoded paths such as `%2e%2e` are not decoded.
- Analyzes saved files only; it does not monitor logs in real time.
- Intended for education, not as a production intrusion detection system.

## Ethics and safety

- The included `sample.log` is synthetic and contains no real user data.
- The program does not capture network traffic or scan any host.
- Do not run it on logs that contain real credentials or personal information.

## Credits

- [tabulate](https://pypi.org/project/tabulate/) for table rendering.
- CS50P for the project guidelines.
