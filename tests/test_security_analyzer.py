import json

from src.security_analyzer import analyze_auth_logs


def test_analyzer_handles_invalid_log_records(tmp_path, monkeypatch):
    """Verify that malformed log records are counted safely."""

    test_log = tmp_path / "test_auth.jsonl"

    test_events = [
        json.dumps({
            "event": "failed_login",
            "source_ip": "203.0.113.50"
        }),

        "{invalid json}",

        json.dumps("this is not a dictionary"),

        json.dumps({
            "event": "failed_login"
        }),

        json.dumps({
            "event": "failed_login",
            "source_ip": "203.0.113.60"
        })
    ]

    test_log.write_text(
        "\n".join(test_events),
        encoding="utf-8"
    )

    monkeypatch.setattr(
        "src.security_analyzer.LOG_FILE",
        test_log
    )

    report = analyze_auth_logs()

    assert report["success"] is True
    assert report["total_events"] == 3
    assert report["invalid_json_lines"] == 1
    assert report["invalid_records"] == 1
    assert report["missing_source_ip"] == 1

    assert report["failed_login_sources"] == [
        {
            "source_ip": "203.0.113.50",
            "failed_attempts": 1,
            "risk": "LOW"
        },
        {
            "source_ip": "203.0.113.60",
            "failed_attempts": 1,
            "risk": "LOW"
        }
    ]

def test_analyzer_classifies_risk_threshold(tmp_path, monkeypatch):
    """Verify LOW and HIGH risk classifications."""

    test_log = tmp_path / "risk_test.jsonl"

    events = []

    # Four failed attempts: expected LOW risk.
    for _ in range(4):
        events.append({
            "event": "failed_login",
            "source_ip": "203.0.113.70"
        })

    # Five failed attempts: expected HIGH risk.
    for _ in range(5):
        events.append({
            "event": "failed_login",
            "source_ip": "203.0.113.80"
        })

    test_log.write_text(
        "\n".join(json.dumps(event) for event in events),
        encoding="utf-8"
    )

    monkeypatch.setattr(
        "src.security_analyzer.LOG_FILE",
        test_log
    )

    report = analyze_auth_logs()

    assert report["success"] is True
    assert report["total_events"] == 9

    findings = {
        item["source_ip"]: item
        for item in report["failed_login_sources"]
    }

    assert findings["203.0.113.70"]["risk"] == "LOW"
    assert findings["203.0.113.70"]["failed_attempts"] == 4

    assert findings["203.0.113.80"]["risk"] == "HIGH"
    assert findings["203.0.113.80"]["failed_attempts"] == 5

def test_analyzer_handles_missing_file(tmp_path, monkeypatch):
    """Verify safe error handling when the log file is missing."""

    missing_log = tmp_path / "missing_auth.jsonl"

    monkeypatch.setattr(
        "src.security_analyzer.LOG_FILE",
        missing_log
    )

    report = analyze_auth_logs()

    assert report["success"] is False

    assert report["error"] == (
        "Approved authentication log file could not be read."
    )

    assert str(tmp_path) not in report["error"]
