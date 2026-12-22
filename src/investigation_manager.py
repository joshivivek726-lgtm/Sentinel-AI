import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from src.threat_intelligence import (
    abuseipdb_lookup,
    mock_threat_lookup
)

# Project directories
PROJECT_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = PROJECT_DIR / "logs" / "sample_auth.jsonl"
INVESTIGATION_DIR = PROJECT_DIR / "docs" / "investigations"


def generate_investigation_id():
    """Generate a unique ID for each security investigation."""
    return f"INV-{uuid.uuid4().hex[:12].upper()}"


def calculate_file_hash(file_path):
    """Calculate the SHA-256 hash of an evidence file."""
    sha256 = hashlib.sha256()

    with Path(file_path).open("rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def create_investigation_record(
    ip_address=None,
    use_live_threat_intelligence=False
):
    """Create and save an investigation evidence record."""

    if not LOG_FILE.is_file():
        raise FileNotFoundError("Approved authentication log file not found.")

    INVESTIGATION_DIR.mkdir(parents=True, exist_ok=True)

    investigation_id = generate_investigation_id()
    evidence_hash = calculate_file_hash(LOG_FILE)
    threat_intelligence = None

    if ip_address is not None:
        if use_live_threat_intelligence:
            threat_intelligence = abuseipdb_lookup(ip_address)
        else:
            threat_intelligence = mock_threat_lookup(ip_address)

    record = {
        "investigation_id": investigation_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "status": "OPEN",
        "evidence": {
            "filename": LOG_FILE.name,
            "sha256": evidence_hash,
            "hash_algorithm": "SHA-256"
        },
        "threat_intelligence": threat_intelligence
    }

    record_path = INVESTIGATION_DIR / f"{investigation_id}.json"

    with record_path.open("x", encoding="utf-8") as file:
        json.dump(record, file, indent=4)

    return record


def verify_evidence_integrity(investigation_id):
    """Compare the current evidence hash with the saved investigation hash."""

    record_path = INVESTIGATION_DIR / f"{investigation_id}.json"

    if not record_path.is_file():
        raise FileNotFoundError("Investigation record not found.")

    with record_path.open("r", encoding="utf-8") as file:
        record = json.load(file)

    evidence_filename = record["evidence"]["filename"]
    original_hash = record["evidence"]["sha256"]

    evidence_path = PROJECT_DIR / "logs" / evidence_filename

    if not evidence_path.is_file():
        return {
            "success": True,
            "integrity_verified": False,
            "message": "Evidence file is missing."
        }

    current_hash = calculate_file_hash(evidence_path)
    integrity_verified = original_hash == current_hash

    return {
        "success": True,
        "integrity_verified": integrity_verified,
        "investigation_id": investigation_id,
        "original_hash": original_hash,
        "current_hash": current_hash,
        "message": (
            "INTEGRITY VERIFIED"
            if integrity_verified
            else "INTEGRITY WARNING: Evidence file has changed."
        )
    }

def update_investigation_record(
    investigation_id,
    status=None,
    notes=None
):
    """Update investigation status and append analyst notes."""

    allowed_statuses = {"OPEN", "IN_PROGRESS", "CLOSED"}

    if (
        not isinstance(investigation_id, str)
        or not investigation_id.startswith("INV-")
        or not investigation_id.replace("INV-", "").isalnum()
    ):
        raise ValueError("Invalid investigation ID.")

    if status is not None:
        if status not in allowed_statuses:
            raise ValueError("Invalid investigation status.")

    if notes is not None:
        if not isinstance(notes, str) or not notes.strip():
            raise ValueError("Notes cannot be empty.")

        if len(notes) > 5000:
            raise ValueError("Notes cannot exceed 5000 characters.")

    record_path = INVESTIGATION_DIR / f"{investigation_id}.json"

    if not record_path.is_file():
        raise FileNotFoundError("Investigation record not found.")

    with record_path.open("r", encoding="utf-8") as file:
        record = json.load(file)

    if status is not None:
        record["status"] = status

    if notes is not None:
        record.setdefault("notes", []).append({
            "created_at": datetime.now(timezone.utc).isoformat(),
            "content": notes.strip()
        })

    with record_path.open("w", encoding="utf-8") as file:
        json.dump(record, file, indent=4)

    return record

def get_all_investigation_records():
    """Retrieve all saved investigation records."""

    INVESTIGATION_DIR.mkdir(parents=True, exist_ok=True)

    records = []

    for record_path in sorted(INVESTIGATION_DIR.glob("INV-*.json")):
        try:
            with record_path.open("r", encoding="utf-8") as file:
                record = json.load(file)

            records.append(record)

        except (OSError, json.JSONDecodeError):
            continue

    return records

if __name__ == "__main__":
    try:
        record = create_investigation_record()

        print("\n===== INVESTIGATION CREATED =====")
        print("Investigation ID:", record["investigation_id"])
        print("Status:", record["status"])
        print("Evidence file:", record["evidence"]["filename"])
        print("SHA-256:", record["evidence"]["sha256"])
        print("\nInvestigation record saved successfully.")

    except (OSError, ValueError) as error:
        print("Investigation creation failed:", error)
