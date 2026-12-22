import json

import pytest

from src import investigation_manager


def setup_test_files(tmp_path, monkeypatch):
    """Create isolated evidence and investigation directories for testing."""

    project_dir = tmp_path
    logs_dir = project_dir / "logs"
    investigations_dir = project_dir / "docs" / "investigations"

    logs_dir.mkdir(parents=True)
    investigations_dir.mkdir(parents=True)

    log_file = logs_dir / "sample_auth.jsonl"
    log_file.write_text(
        '{"event": "failed_login", "source_ip": "192.0.2.10"}\n',
        encoding="utf-8"
    )

    monkeypatch.setattr(investigation_manager, "PROJECT_DIR", project_dir)
    monkeypatch.setattr(investigation_manager, "LOG_FILE", log_file)
    monkeypatch.setattr(
        investigation_manager,
        "INVESTIGATION_DIR",
        investigations_dir
    )

    return log_file, investigations_dir


def test_investigation_ids_are_unique():
    first_id = investigation_manager.generate_investigation_id()
    second_id = investigation_manager.generate_investigation_id()

    assert first_id.startswith("INV-")
    assert second_id.startswith("INV-")
    assert first_id != second_id


def test_calculate_file_hash(tmp_path):
    test_file = tmp_path / "evidence.txt"
    test_file.write_text("Sentinel AI evidence", encoding="utf-8")

    first_hash = investigation_manager.calculate_file_hash(test_file)

    assert len(first_hash) == 64
    assert first_hash == investigation_manager.calculate_file_hash(test_file)


def test_create_investigation_record(tmp_path, monkeypatch):
    setup_test_files(tmp_path, monkeypatch)

    record = investigation_manager.create_investigation_record()

    record_path = (
        investigation_manager.INVESTIGATION_DIR
        / f"{record['investigation_id']}.json"
    )

    assert record_path.is_file()
    assert record["status"] == "OPEN"
    assert record["evidence"]["filename"] == "sample_auth.jsonl"
    assert record["evidence"]["hash_algorithm"] == "SHA-256"

    saved_record = json.loads(record_path.read_text(encoding="utf-8"))

    assert saved_record["investigation_id"] == record["investigation_id"]


def test_verify_evidence_integrity_success(tmp_path, monkeypatch):
    setup_test_files(tmp_path, monkeypatch)

    record = investigation_manager.create_investigation_record()

    result = investigation_manager.verify_evidence_integrity(
        record["investigation_id"]
    )

    assert result["success"] is True
    assert result["integrity_verified"] is True
    assert result["message"] == "INTEGRITY VERIFIED"


def test_detect_modified_evidence(tmp_path, monkeypatch):
    log_file, _ = setup_test_files(tmp_path, monkeypatch)

    record = investigation_manager.create_investigation_record()

    # Modify the test evidence after its hash has been recorded.
    with log_file.open("a", encoding="utf-8") as file:
        file.write("TAMPERED TEST DATA\n")

    result = investigation_manager.verify_evidence_integrity(
        record["investigation_id"]
    )

    assert result["success"] is True
    assert result["integrity_verified"] is False
    assert result["message"] == (
        "INTEGRITY WARNING: Evidence file has changed."
    )


def test_missing_investigation_record(tmp_path, monkeypatch):
    setup_test_files(tmp_path, monkeypatch)

    with pytest.raises(FileNotFoundError):
        investigation_manager.verify_evidence_integrity(
            "INV-DOESNOTEXIST"
        )


def test_missing_evidence_file(tmp_path, monkeypatch):
    log_file, _ = setup_test_files(tmp_path, monkeypatch)

    record = investigation_manager.create_investigation_record()

    log_file.unlink()

    result = investigation_manager.verify_evidence_integrity(
        record["investigation_id"]
    )

    assert result["success"] is True
    assert result["integrity_verified"] is False
    assert result["message"] == "Evidence file is missing."
def test_investigation_includes_threat_intelligence(
    tmp_path, monkeypatch
):
    setup_test_files(tmp_path, monkeypatch)

    record = investigation_manager.create_investigation_record(
        "8.8.8.8"
    )

    threat_data = record["threat_intelligence"]

    assert threat_data["valid"] is True
    assert threat_data["lookup_performed"] is True
    assert threat_data["threat_level"] == "LOW"

    assert threat_data["abuse_confidence_score"] == 5
    assert threat_data["source"] == "Mock Threat Intelligence Provider"
    assert "lookup_timestamp" in threat_data

    record_path = (
        investigation_manager.INVESTIGATION_DIR
        / f"{record['investigation_id']}.json"
    )

    saved_record = json.loads(
        record_path.read_text(encoding="utf-8")
    )

    saved_threat_data = saved_record["threat_intelligence"]

    assert saved_threat_data["abuse_confidence_score"] == 5
    assert saved_threat_data["source"] == "Mock Threat Intelligence Provider"
    assert "lookup_timestamp" in saved_threat_data


def test_investigation_skips_private_ip_lookup(
    tmp_path, monkeypatch
):
    setup_test_files(tmp_path, monkeypatch)

    record = investigation_manager.create_investigation_record(
        "192.168.1.10"
    )

    threat_data = record["threat_intelligence"]

    assert threat_data["valid"] is True
    assert threat_data["lookup_performed"] is False
    assert threat_data["threat_level"] == "UNKNOWN"


def test_investigation_without_ip_preserves_existing_behavior(
    tmp_path, monkeypatch
):
    setup_test_files(tmp_path, monkeypatch)

    record = investigation_manager.create_investigation_record()

    assert record["status"] == "OPEN"
    assert record["threat_intelligence"] is None


def test_investigation_uses_mock_lookup_by_default(
    tmp_path, monkeypatch
):
    setup_test_files(tmp_path, monkeypatch)

    mock_called = []

    def fake_mock_lookup(ip_address):
        mock_called.append(ip_address)
        return {
            "valid": True,
            "lookup_performed": True,
            "threat_level": "LOW"
        }

    def unexpected_live_lookup(ip_address):
        pytest.fail("Live AbuseIPDB lookup should not run by default.")

    monkeypatch.setattr(
        investigation_manager,
        "mock_threat_lookup",
        fake_mock_lookup
    )

    monkeypatch.setattr(
        investigation_manager,
        "abuseipdb_lookup",
        unexpected_live_lookup
    )

    record = investigation_manager.create_investigation_record(
        "8.8.8.8"
    )

    assert mock_called == ["8.8.8.8"]
    assert record["threat_intelligence"]["threat_level"] == "LOW"


def test_investigation_uses_live_lookup_when_enabled(
    tmp_path, monkeypatch
):
    setup_test_files(tmp_path, monkeypatch)

    live_called = []

    def fake_live_lookup(ip_address):
        live_called.append(ip_address)
        return {
            "valid": True,
            "lookup_performed": True,
            "threat_level": "HIGH",
            "provider": "AbuseIPDB"
        }

    def unexpected_mock_lookup(ip_address):
        pytest.fail("Mock lookup should not run when live lookup is enabled.")

    monkeypatch.setattr(
        investigation_manager,
        "abuseipdb_lookup",
        fake_live_lookup
    )

    monkeypatch.setattr(
        investigation_manager,
        "mock_threat_lookup",
        unexpected_mock_lookup
    )

    record = investigation_manager.create_investigation_record(
        "8.8.8.8",
        use_live_threat_intelligence=True
    )

    assert live_called == ["8.8.8.8"]
    assert record["threat_intelligence"]["provider"] == "AbuseIPDB"
    assert record["threat_intelligence"]["threat_level"] == "HIGH"

def test_update_investigation_status_and_notes(tmp_path, monkeypatch):
    setup_test_files(tmp_path, monkeypatch)

    record = investigation_manager.create_investigation_record(
        "8.8.8.8"
    )

    updated = investigation_manager.update_investigation_record(
        record["investigation_id"],
        status="IN_PROGRESS",
        notes="Analyst started investigating this IP."
    )

    assert updated["status"] == "IN_PROGRESS"
    assert len(updated["notes"]) == 1
    assert updated["notes"][0]["content"] == (
        "Analyst started investigating this IP."
    )
    assert "created_at" in updated["notes"][0]

    # Confirm evidence and threat intelligence were preserved.
    assert updated["evidence"] == record["evidence"]
    assert updated["threat_intelligence"] == record["threat_intelligence"]


def test_append_multiple_investigation_notes(tmp_path, monkeypatch):
    setup_test_files(tmp_path, monkeypatch)

    record = investigation_manager.create_investigation_record()

    investigation_manager.update_investigation_record(
        record["investigation_id"],
        notes="First analyst observation."
    )

    updated = investigation_manager.update_investigation_record(
        record["investigation_id"],
        notes="Second analyst observation."
    )

    assert len(updated["notes"]) == 2
    assert updated["notes"][0]["content"] == "First analyst observation."
    assert updated["notes"][1]["content"] == "Second analyst observation."


def test_reject_invalid_investigation_status(tmp_path, monkeypatch):
    setup_test_files(tmp_path, monkeypatch)

    record = investigation_manager.create_investigation_record()

    with pytest.raises(ValueError, match="Invalid investigation status"):
        investigation_manager.update_investigation_record(
            record["investigation_id"],
            status="INVALID"
        )


def test_reject_empty_investigation_notes(tmp_path, monkeypatch):
    setup_test_files(tmp_path, monkeypatch)

    record = investigation_manager.create_investigation_record()

    with pytest.raises(ValueError, match="Notes cannot be empty"):
        investigation_manager.update_investigation_record(
            record["investigation_id"],
            notes="   "
        )


def test_update_missing_investigation(tmp_path, monkeypatch):
    setup_test_files(tmp_path, monkeypatch)

    with pytest.raises(FileNotFoundError):
        investigation_manager.update_investigation_record(
            "INV-DOESNOTEXIST",
            status="CLOSED"
        )