from src.threat_intelligence import (
    validate_ip_address,
    is_safe_for_threat_lookup,
    mock_threat_lookup
)

def test_valid_public_ip():
    result = validate_ip_address("8.8.8.8")

    assert result["valid"] is True
    assert result["is_global"] is True


def test_documentation_ip_blocked():
    assert is_safe_for_threat_lookup("203.0.113.10") is False


def test_private_ip_blocked():
    assert is_safe_for_threat_lookup("192.168.1.10") is False


def test_invalid_ip_rejected():
    result = validate_ip_address("invalid-ip")

    assert result["valid"] is False


def test_public_ip_allowed():
    assert is_safe_for_threat_lookup("8.8.8.8") is True


def test_ipv6_validation():
    result = validate_ip_address("2001:4860:4860::8888")

    assert result["valid"] is True
    assert result["version"] == 6
def test_mock_lookup_for_public_ip():
    result = mock_threat_lookup("8.8.8.8")

    assert result["valid"] is True
    assert result["lookup_performed"] is True
    assert result["threat_level"] == "LOW"
    assert result["source"] == "Mock Threat Intelligence Provider"


def test_mock_lookup_skips_private_ip():
    result = mock_threat_lookup("192.168.1.10")

    assert result["valid"] is True
    assert result["lookup_performed"] is False
    assert result["threat_level"] == "UNKNOWN"


def test_mock_lookup_rejects_invalid_ip():
    result = mock_threat_lookup("invalid-ip")

    assert result["valid"] is False
    assert result["lookup_performed"] is False
    assert result["threat_level"] == "UNKNOWN"


def test_mock_lookup_skips_documentation_ip():
    result = mock_threat_lookup("203.0.113.10")

    assert result["valid"] is True
    assert result["lookup_performed"] is False
    assert result["threat_level"] == "UNKNOWN"
