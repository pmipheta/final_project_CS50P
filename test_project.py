from project import parse_log_lines


def test_parse_log_lines_valid():
    lines = [
        "2026-12-05 01:12:01 192.168.1.10 SUCCESS user=admin path=/dashboard"
    ]
    records = parse_log_lines(lines)

    assert len(records) == 1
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