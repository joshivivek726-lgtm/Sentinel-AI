import json
from collections import Counter
from pathlib import Path

# Resolve the project directory independently of the current terminal location
PROJECT_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = PROJECT_DIR / "logs" / "sample_auth.jsonl"

FAILED_LOGIN_THRESHOLD = 5


def analyze_auth_logs():
    """Read approved authentication logs and return structured findings."""

    failed_attempts = Counter()
    total_events = 0
    invalid_json_lines = 0
    invalid_records = 0
    missing_source_ip = 0

    try:
        with LOG_FILE.open("r", encoding="utf-8") as file:

            for line_number, line in enumerate(file, start=1):

                if not line.strip():
                    continue

                try:
                    event = json.loads(line)

                    if not isinstance(event, dict):
                        invalid_records += 1
                        continue

                    total_events += 1

                    if event.get("event") == "failed_login":

                        source_ip = event.get("source_ip")

                        if isinstance(source_ip, str) and source_ip.strip():
                            failed_attempts[source_ip] += 1
                        else:
                            missing_source_ip += 1

                except json.JSONDecodeError:
                    invalid_json_lines += 1

    except OSError:
        return {
            "success": False,
            "error": "Approved authentication log file could not be read."
        }

    findings = []

    for ip, count in failed_attempts.items():

        risk = (
            "HIGH"
            if count >= FAILED_LOGIN_THRESHOLD
            else "LOW"
        )

        findings.append({
            "source_ip": ip,
            "failed_attempts": count,
            "risk": risk
        })

    findings.sort(
        key=lambda item: item["failed_attempts"],
        reverse=True
    )

    return {
        "success": True,
        "total_events": total_events,
        "failed_login_sources": findings,
        "invalid_json_lines": invalid_json_lines,
        "invalid_records": invalid_records,
        "missing_source_ip": missing_source_ip
    }


if __name__ == "__main__":

    report = analyze_auth_logs()

    print("\n===== SECURITY ANALYSIS REPORT =====")

    if not report["success"]:
        print(report["error"])
    else:
        print("Total valid events:", report["total_events"])

        for finding in report["failed_login_sources"]:
            print(
                f"IP: {finding['source_ip']} | "
                f"Failed attempts: {finding['failed_attempts']} | "
                f"Risk: {finding['risk']}"
            )

        print("Invalid JSON lines:", report["invalid_json_lines"])
        print("Invalid records:", report["invalid_records"])
        print("Missing source IP:", report["missing_source_ip"])