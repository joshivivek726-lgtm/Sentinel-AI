from src.threat_intelligence import (
    validate_ip_address,
    is_safe_for_threat_lookup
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
