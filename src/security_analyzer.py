import json
from collections import Counter
from pathlib import Path

# Resolve the project directory independently of the current terminal location.
PROJECT_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = PROJECT_DIR / "logs" / "sample_auth.jsonl"

FAILED_LOGIN_THRESHOLD = 5
MFA_FAILURE_THRESHOLD = 3


def analyze_auth_logs():
    """Read approved authentication logs and return structured findings."""

    failed_attempts = Counter()
    mfa_failed_attempts = Counter()
    mfa_successful_attempts = Counter()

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
                except json.JSONDecodeError:
                    invalid_json_lines += 1
                    continue

                if not isinstance(event, dict):
                    invalid_records += 1
                    continue

                total_events += 1

                event_type = event.get("event")
                source_ip = event.get("source_ip")

                valid_source_ip = (
                    isinstance(source_ip, str) and bool(source_ip.strip())
                )

                # Analyze failed login events.
                if event_type == "failed_login":
                    if valid_source_ip:
                        failed_attempts[source_ip] += 1
                    else:
                        missing_source_ip += 1

                # Analyze MFA events.
                elif event_type in ("mfa_failed", "mfa_success"):
                    username = event.get("username")

                    if (
                        isinstance(username, str)
                        and username.strip()
                        and valid_source_ip
                    ):
                        mfa_key = (username, source_ip)

                        if event_type == "mfa_failed":
                            mfa_failed_attempts[mfa_key] += 1
                        else:
                            mfa_successful_attempts[mfa_key] += 1

    except OSError:
        return {
            "success": False,
            "error": "Approved authentication log file could not be read.",
        }

    # Build failed login findings.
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
            "risk": risk,
        })

    findings.sort(
        key=lambda item: item["failed_attempts"],
        reverse=True,
    )

    # Build MFA findings.
    mfa_findings = []

    for (username, source_ip), count in mfa_failed_attempts.items():
        risk = (
            "HIGH"
            if count >= MFA_FAILURE_THRESHOLD
            else "LOW"
        )

        mfa_findings.append({
            "username": username,
            "source_ip": source_ip,
            "failed_attempts": count,
            "successful_attempts": mfa_successful_attempts.get(
                (username, source_ip), 0
            ),
            "risk": risk,
        })

    # Return the complete security report.
    return {
        "success": True,
        "total_events": total_events,
        "failed_login_sources": findings,
        "mfa_findings": mfa_findings,
        "total_mfa_failed": sum(mfa_failed_attempts.values()),
        "total_mfa_successful": sum(mfa_successful_attempts.values()),
        "invalid_json_lines": invalid_json_lines,
        "invalid_records": invalid_records,
        "missing_source_ip": missing_source_ip,
    }


if __name__ == "__main__":
    report = analyze_auth_logs()

    print("\n===== SECURITY ANALYSIS REPORT =====")

    if not report["success"]:
        print(report["error"])
    else:
        print("Total valid events:", report["total_events"])

        print("\n--- Failed Login Analysis ---")

        for finding in report["failed_login_sources"]:
            print(
                f"IP: {finding['source_ip']} | "
                f"Failed attempts: {finding['failed_attempts']} | "
                f"Risk: {finding['risk']}"
            )

        print("\n--- MFA Analysis ---")

        print("Total MFA failures:", report["total_mfa_failed"])
        print("Total MFA successes:", report["total_mfa_successful"])

        for finding in report["mfa_findings"]:
            print(
                f"Username: {finding['username']} | "
                f"IP: {finding['source_ip']} | "
                f"Failed MFA: {finding['failed_attempts']} | "
                f"Successful MFA: {finding['successful_attempts']} | "
                f"Risk: {finding['risk']}"
            )

        print("\n--- Log Validation ---")
        print("Invalid JSON lines:", report["invalid_json_lines"])
        print("Invalid records:", report["invalid_records"])
        print("Missing source IP:", report["missing_source_ip"])
