from project import (
    parse_log_lines,
    detect_bruteforce,
    detect_suspicious_paths,
    evaluate_threat_level,
    render_report,
)

def test_parse_log_lines_valid():
    lines = [
        "2026-12-05 01:12:01 192.168.1.10 SUCCESS user=admin path=/dashboard"
    ]
    records = parse_log_lines(lines)

    assert len(records) == 1
    assert records[0]["timestamp"] == "2026-12-05 01:12:01"
    assert records[0]["ip"] == "192.168.1.10"
    assert records[0]["status"] == "SUCCESS"
    assert records[0]["username"] == "admin"
    assert records[0]["path"] == "/dashboard"


def test_parse_log_lines_skips_invalid():
    lines = [
        "this is not a valid log line",
        "2026-12-05 01:12:01 192.168.1.10 SUCCESS user=admin path=/dashboard",
    ]
    assert len(parse_log_lines(lines)) == 1


def test_parse_log_lines_empty():
    assert parse_log_lines([]) == []


def test_parse_log_lines_path_with_spaces():
    lines = [
        "2026-12-05 02:00:16 45.33.22.11 FAILED "
        "user=root path=/?q=SELECT * FROM users"
    ]
    records = parse_log_lines(lines)

    assert len(records) == 1
    assert records[0]["path"] == "/?q=SELECT * FROM users"


def test_detect_bruteforce_below_threshold():
    lines = [
        f"2026-12-05 00:00:0{i} 45.33.22.11 FAILED user=user path=/login"
        for i in range(4)
    ]
    records = parse_log_lines(lines)
    assert detect_bruteforce(records) == {}


def test_detect_bruteforce_at_threshold():
    lines = [
        f"2026-12-05 00:00:0{i} 45.33.22.11 FAILED user=user path=/login"
        for i in range(5)
    ]
    records = parse_log_lines(lines)
    assert detect_bruteforce(records) == {"45.33.22.11": 5}


def test_detect_bruteforce_ignores_success():
    lines = [
        f"2026-12-05 00:00:0{i} 45.33.22.11 SUCCESS user=user path=/login"
        for i in range(10)
    ]
    records = parse_log_lines(lines)
    assert detect_bruteforce(records) == {}


def test_detect_bruteforce_multiple_ips():
    lines = [
        f"2026-12-05 00:00:0{i} 1.1.1.1 FAILED user=user path=/login"
        for i in range(5)
    ]
    lines += [
        f"2026-12-05 00:01:0{i} 2.2.2.2 FAILED user=user path=/login"
        for i in range(6)
    ]
    records = parse_log_lines(lines)

    assert detect_bruteforce(records) == {
        "1.1.1.1": 5,
        "2.2.2.2": 6,
    }


def test_detect_bruteforce_custom_threshold():
    lines = [
        f"2026-12-05 00:00:0{i} 45.33.22.11 FAILED user=user path=/login"
        for i in range(3)
    ]
    records = parse_log_lines(lines)
    assert detect_bruteforce(records, threshold=3) == {"45.33.22.11": 3}


def test_detect_suspicious_paths_default():
    lines = [
        "2026-12-05 02:00:10 103.21.44.8 SUCCESS user=anonymous path=/.env",
        "2026-12-05 02:00:12 192.168.1.10 SUCCESS user=admin path=/dashboard",
    ]
    records = parse_log_lines(lines)
    hits = detect_suspicious_paths(records)

    assert len(hits) == 1
    assert hits[0]["timestamp"] == "2026-12-05 02:00:10"
    assert hits[0]["ip"] == "103.21.44.8"
    assert hits[0]["path"] == "/.env"
    assert hits[0]["matched"] == "/.env"


def test_detect_suspicious_paths_case_insensitive():
    lines = [
        "2026-12-05 02:00:10 103.21.44.8 SUCCESS user=anonymous path=/.ENV"
    ]
    records = parse_log_lines(lines)
    assert len(detect_suspicious_paths(records)) == 1


def test_detect_suspicious_paths_custom_blacklist():
    lines = [
        "2026-12-05 02:00:10 103.21.44.8 SUCCESS user=anonymous path=/secret"
    ]
    records = parse_log_lines(lines)
    hits = detect_suspicious_paths(records, blacklist=["/secret"])

    assert len(hits) == 1
    assert hits[0]["matched"] == "/secret"


def test_detect_suspicious_paths_no_match():
    lines = [
        "2026-12-05 02:00:10 192.168.1.10 SUCCESS user=admin path=/dashboard"
    ]
    records = parse_log_lines(lines)
    assert detect_suspicious_paths(records) == []


def test_detect_suspicious_paths_one_hit_per_record():
    lines = [
        "2026-12-05 02:00:10 103.21.44.8 SUCCESS user=anonymous path=/.env/wp-admin"
    ]
    records = parse_log_lines(lines)
    hits = detect_suspicious_paths(records)

    assert len(hits) == 1


def test_detect_suspicious_paths_sql_with_spaces():
    lines = [
        "2026-12-05 02:00:16 45.33.22.11 FAILED "
        "user=root path=/?q=SELECT * FROM users"
    ]
    records = parse_log_lines(lines)
    hits = detect_suspicious_paths(records)

    assert len(hits) == 1
    assert hits[0]["matched"] == "select * from"


def test_evaluate_threat_level_low():
    lines = [
        "2026-12-05 00:00:00 192.168.1.10 SUCCESS user=admin path=/dashboard"
    ]
    records = parse_log_lines(lines)
    brute_force = detect_bruteforce(records)
    hits = detect_suspicious_paths(records)

    assert evaluate_threat_level(brute_force, hits) == "LOW"


def test_evaluate_threat_level_medium_bruteforce():
    lines = [
        f"2026-12-05 00:00:0{i} 45.33.22.11 FAILED user=user path=/login"
        for i in range(5)
    ]
    records = parse_log_lines(lines)
    brute_force = detect_bruteforce(records)

    assert evaluate_threat_level(brute_force, []) == "MEDIUM"


def test_evaluate_threat_level_medium_one_hit():
    lines = [
        "2026-12-05 02:00:10 103.21.44.8 SUCCESS user=anonymous path=/.env"
    ]
    records = parse_log_lines(lines)
    hits = detect_suspicious_paths(records)

    assert evaluate_threat_level({}, hits) == "MEDIUM"


def test_evaluate_threat_level_high_bruteforce():
    lines = [
        f"2026-12-05 00:00:{i:02d} 45.33.22.11 FAILED user=user path=/login"
        for i in range(10)
    ]
    records = parse_log_lines(lines)
    brute_force = detect_bruteforce(records)

    assert evaluate_threat_level(brute_force, []) == "HIGH"


def test_evaluate_threat_level_high_hits():
    lines = [
        "2026-12-05 02:00:10 103.21.44.8 SUCCESS user=anonymous path=/.env",
        "2026-12-05 02:00:12 103.21.44.8 FAILED user=admin path=/wp-admin",
        "2026-12-05 02:00:14 103.21.44.8 FAILED user=root path=/etc/passwd",
    ]
    records = parse_log_lines(lines)
    hits = detect_suspicious_paths(records)

    assert evaluate_threat_level({}, hits) == "HIGH"


def test_render_report_contains_summary():
    lines = [
        "2026-12-05 01:13:05 45.33.22.11 FAILED user=root path=/login",
        "2026-12-05 01:13:07 45.33.22.11 FAILED user=admin path=/login",
        "2026-12-05 01:13:09 45.33.22.11 FAILED user=user1 path=/login",
        "2026-12-05 01:13:11 45.33.22.11 FAILED user=test path=/login",
        "2026-12-05 01:13:14 45.33.22.11 FAILED user=guest path=/login",
        "2026-12-05 02:00:10 103.21.44.8 SUCCESS user=anonymous path=/.env",
    ]
    records = parse_log_lines(lines)
    brute_force = detect_bruteforce(records)
    hits = detect_suspicious_paths(records)
    level = evaluate_threat_level(brute_force, hits)

    report = render_report(
        "sample.log",
        len(lines),
        records,
        brute_force,
        hits,
        level,
    )

    assert isinstance(report, str)
    assert "sample.log" in report
    assert "Lines: 6 | Parsed: 6" in report
    assert f"Threat level: {level}" in report
    assert "45.33.22.11" in report
    assert "103.21.44.8" in report
    assert "/.env" in report


def test_render_report_empty():
    lines = [
        "2026-12-05 00:00:00 192.168.1.10 SUCCESS user=admin path=/dashboard",
        "2026-12-05 00:00:01 192.168.1.10 SUCCESS user=admin path=/settings",
    ]
    records = parse_log_lines(lines)

    report = render_report("clean.log", len(lines), records, {}, [], "LOW")

    assert "clean.log" in report
    assert "LOW" in report
    assert "Brute force" in report
    assert "Suspicious paths" in report
    assert report.count("(none)") == 2