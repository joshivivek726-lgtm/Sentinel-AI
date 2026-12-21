from unittest.mock import Mock

import src.threat_intelligence as threat_intelligence

from src.threat_intelligence import (
    validate_ip_address,
    is_safe_for_threat_lookup,
    mock_threat_lookup,
    abuseipdb_lookup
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


def test_abuseipdb_lookup_success(monkeypatch):
    # Arrange: provide a fake API key
    monkeypatch.setattr(
        threat_intelligence,
        "ABUSEIPDB_API_KEY",
        "test-api-key"
    )

    # Arrange: simulate a successful API response
    mock_response = Mock()
    mock_response.json.return_value = {
        "data": {
            "abuseConfidenceScore": 85,
            "countryCode": "US",
            "isp": "Example ISP",
            "totalReports": 12
        }
    }

    mock_get = Mock(return_value=mock_response)

    monkeypatch.setattr(
        threat_intelligence.requests,
        "get",
        mock_get
    )

    # Act: perform the simulated lookup
    result = abuseipdb_lookup("8.8.8.8")

    # Assert: verify the result
    assert result["valid"] is True
    assert result["lookup_performed"] is True
    assert result["threat_level"] == "HIGH"
    assert result["abuse_confidence_score"] == 85
    assert result["source"] == "AbuseIPDB"

    # Verify that the API request was simulated
    mock_get.assert_called_once()


def test_abuseipdb_lookup_medium_threat(monkeypatch):
    monkeypatch.setattr(
        threat_intelligence,
        "ABUSEIPDB_API_KEY",
        "test-api-key"
    )

    mock_response = Mock()
    mock_response.json.return_value = {
        "data": {
            "abuseConfidenceScore": 50,
            "countryCode": "US",
            "isp": "Example ISP",
            "totalReports": 5
        }
    }

    monkeypatch.setattr(
        threat_intelligence.requests,
        "get",
        Mock(return_value=mock_response)
    )

    result = abuseipdb_lookup("8.8.8.8")

    assert result["lookup_performed"] is True
    assert result["threat_level"] == "MEDIUM"
    assert result["abuse_confidence_score"] == 50


def test_abuseipdb_lookup_low_threat(monkeypatch):
    monkeypatch.setattr(
        threat_intelligence,
        "ABUSEIPDB_API_KEY",
        "test-api-key"
    )

    mock_response = Mock()
    mock_response.json.return_value = {
        "data": {
            "abuseConfidenceScore": 10,
            "countryCode": "US",
            "isp": "Example ISP",
            "totalReports": 1
        }
    }

    monkeypatch.setattr(
        threat_intelligence.requests,
        "get",
        Mock(return_value=mock_response)
    )

    result = abuseipdb_lookup("8.8.8.8")

    assert result["lookup_performed"] is True
    assert result["threat_level"] == "LOW"
    assert result["abuse_confidence_score"] == 10


def test_abuseipdb_blocks_private_ip(monkeypatch):
    monkeypatch.setattr(
        threat_intelligence,
        "ABUSEIPDB_API_KEY",
        "test-api-key"
    )

    mock_get = Mock()

    monkeypatch.setattr(
        threat_intelligence.requests,
        "get",
        mock_get
    )

    result = abuseipdb_lookup("192.168.1.10")

    assert result["valid"] is True
    assert result["lookup_performed"] is False
    assert result["threat_level"] == "UNKNOWN"

    # Confirm no external request was attempted
    mock_get.assert_not_called()

def test_abuseipdb_missing_api_key(monkeypatch):
    monkeypatch.setattr(
        threat_intelligence,
        "ABUSEIPDB_API_KEY",
        None
    )

    mock_get = Mock()

    monkeypatch.setattr(
        threat_intelligence.requests,
        "get",
        mock_get
    )

    result = abuseipdb_lookup("8.8.8.8")

    assert result["valid"] is True
    assert result["lookup_performed"] is False
    assert result["threat_level"] == "UNKNOWN"
    assert result["message"] == "AbuseIPDB API key is not configured."

    mock_get.assert_not_called()

def test_abuseipdb_handles_timeout(monkeypatch):
    monkeypatch.setattr(
        threat_intelligence,
        "ABUSEIPDB_API_KEY",
        "test-api-key"
    )

    mock_get = Mock(
        side_effect=threat_intelligence.requests.Timeout
    )

    monkeypatch.setattr(
        threat_intelligence.requests,
        "get",
        mock_get
    )

    result = abuseipdb_lookup("8.8.8.8")

    assert result["valid"] is True
    assert result["lookup_performed"] is False
    assert result["threat_level"] == "UNKNOWN"
    assert result["message"] == "AbuseIPDB request failed or timed out."

    mock_get.assert_called_once()

def test_abuseipdb_handles_http_error(monkeypatch):
    monkeypatch.setattr(
        threat_intelligence,
        "ABUSEIPDB_API_KEY",
        "test-api-key"
    )

    mock_response = Mock()
    mock_response.raise_for_status.side_effect = (
        threat_intelligence.requests.HTTPError("401 Unauthorized")
    )

    mock_get = Mock(return_value=mock_response)

    monkeypatch.setattr(
        threat_intelligence.requests,
        "get",
        mock_get
    )

    result = abuseipdb_lookup("8.8.8.8")

    assert result["lookup_performed"] is False
    assert result["threat_level"] == "UNKNOWN"
    assert result["message"] == "AbuseIPDB request failed or timed out."

    mock_get.assert_called_once()

def test_abuseipdb_handles_invalid_response(monkeypatch):
    monkeypatch.setattr(
        threat_intelligence,
        "ABUSEIPDB_API_KEY",
        "test-api-key"
    )

    mock_response = Mock()
    mock_response.json.return_value = {
        "data": {
            "abuseConfidenceScore": "unknown"
        }
    }

    mock_get = Mock(return_value=mock_response)

    monkeypatch.setattr(
        threat_intelligence.requests,
        "get",
        mock_get
    )

    result = abuseipdb_lookup("8.8.8.8")

    assert result["lookup_performed"] is False
    assert result["threat_level"] == "UNKNOWN"
    assert result["message"] == "AbuseIPDB returned an invalid response."

    mock_get.assert_called_once()

def test_abuseipdb_rejects_invalid_ip(monkeypatch):
    monkeypatch.setattr(
        threat_intelligence,
        "ABUSEIPDB_API_KEY",
        "test-api-key"
    )

    mock_get = Mock()

    monkeypatch.setattr(
        threat_intelligence.requests,
        "get",
        mock_get
    )

    result = abuseipdb_lookup("not-an-ip-address")

    assert result["valid"] is False
    assert result["lookup_performed"] is False
    assert result["threat_level"] == "UNKNOWN"
    assert result["message"] == "Invalid IP address."

    mock_get.assert_not_called()

def test_abuseipdb_request_configuration(monkeypatch):
    monkeypatch.setattr(
        threat_intelligence,
        "ABUSEIPDB_API_KEY",
        "test-api-key"
    )

    mock_response = Mock()
    mock_response.json.return_value = {
        "data": {
            "abuseConfidenceScore": 10
        }
    }

    mock_get = Mock(return_value=mock_response)

    monkeypatch.setattr(
        threat_intelligence.requests,
        "get",
        mock_get
    )

    abuseipdb_lookup("8.8.8.8")

    mock_get.assert_called_once_with(
        threat_intelligence.ABUSEIPDB_API_URL,
        headers={
            "Accept": "application/json",
            "Key": "test-api-key"
        },
        params={
            "ipAddress": "8.8.8.8",
            "maxAgeInDays": 90
        },
        timeout=10
    )

def test_abuseipdb_handles_missing_confidence_score(monkeypatch):
    threat_intelligence.ABUSEIPDB_API_KEY = "test-api-key"

    mock_response = Mock()
    mock_response.json.return_value = {
        "data": {
            "countryCode": "US",
            "isp": "Example ISP",
            "totalReports": 5
        }
    }

    mock_response.raise_for_status.return_value = None

    monkeypatch.setattr(
        threat_intelligence.requests,
        "get",
        Mock(return_value=mock_response)
    )

    result = abuseipdb_lookup("8.8.8.8")

    assert result["lookup_performed"] is False
    assert result["threat_level"] == "UNKNOWN"
    assert result["message"] == "AbuseIPDB returned an invalid response."
