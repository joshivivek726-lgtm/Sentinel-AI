import ipaddress
import os
from datetime import datetime, timezone
from pathlib import Path

import requests
from dotenv import load_dotenv


# Load environment variables from the project root .env file
PROJECT_DIR = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_DIR / ".env")


# AbuseIPDB configuration
ABUSEIPDB_API_URL = "https://api.abuseipdb.com/api/v2/check"
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
def get_lookup_timestamp():
    """Return the current UTC timestamp for threat intelligence records."""
    return datetime.now(timezone.utc).isoformat()
def validate_ip_address(ip_address):
    """
    Validate an IP address and identify its address category.
    """
    try:
        parsed_ip = ipaddress.ip_address(ip_address)

        return {
            "valid": True,
            "ip_address": str(parsed_ip),
            "version": parsed_ip.version,
            "is_private": parsed_ip.is_private,
            "is_global": parsed_ip.is_global,
            "is_reserved": parsed_ip.is_reserved
        }

    except ValueError:
        return {
            "valid": False,
            "ip_address": ip_address,
            "message": "Invalid IP address."
        }


def is_safe_for_threat_lookup(ip_address):
    """
    Allow external threat lookups only for globally routable IPs.
    """
    result = validate_ip_address(ip_address)

    if not result["valid"]:
        return False

    return result["is_global"]



def mock_threat_lookup(ip_address):
    """Simulate a threat intelligence lookup without external API calls."""

    validation = validate_ip_address(ip_address)
    lookup_timestamp = get_lookup_timestamp()

    if not validation["valid"]:
        return {
            "ip_address": ip_address,
            "valid": False,
            "lookup_performed": False,
            "threat_level": "UNKNOWN",
            "abuse_confidence_score": None,
            "source": "Mock Threat Intelligence Provider",
            "lookup_timestamp": lookup_timestamp,
            "message": "Invalid IP address."
        }

    if not is_safe_for_threat_lookup(ip_address):
        return {
            "ip_address": validation["ip_address"],
            "valid": True,
            "lookup_performed": False,
            "threat_level": "UNKNOWN",
            "abuse_confidence_score": None,
            "source": "Mock Threat Intelligence Provider",
            "lookup_timestamp": lookup_timestamp,
            "message": "IP address is not globally routable. Lookup skipped."
        }

    return {
        "ip_address": validation["ip_address"],
        "valid": True,
        "lookup_performed": True,
        "threat_level": "LOW",
        "abuse_confidence_score": 5,
        "source": "Mock Threat Intelligence Provider",
        "lookup_timestamp": lookup_timestamp,
        "message": "Simulated lookup completed. No known threat in mock data."
    }


def abuseipdb_lookup(ip_address):
    """
    Check a globally routable IP address using AbuseIPDB.
    """

    lookup_timestamp = get_lookup_timestamp()

    # Step 1: Validate the IP address
    validation = validate_ip_address(ip_address)
    
    if not validation["valid"]:
        return {
            "ip_address": ip_address,
            "valid": False,
            "lookup_performed": False,
            "threat_level": "UNKNOWN",
            "lookup_timestamp": lookup_timestamp,
            "message": "Invalid IP address."
        }

    # Step 2: Block non-global IP addresses
    if not is_safe_for_threat_lookup(ip_address):
        return {
            "ip_address": validation["ip_address"],
            "valid": True,
            "lookup_performed": False,
            "threat_level": "UNKNOWN",
            "lookup_timestamp": lookup_timestamp,
            "message": "IP address is not globally routable. Lookup skipped."
        }

    # Step 3: Check API key availability
    if not ABUSEIPDB_API_KEY:
        return {
            "ip_address": validation["ip_address"],
            "valid": True,
            "lookup_performed": False,
            "threat_level": "UNKNOWN",
            "lookup_timestamp": lookup_timestamp,
            "message": "AbuseIPDB API key is not configured."
        }

    # Step 4: Prepare API request
    headers = {
        "Accept": "application/json",
        "Key": ABUSEIPDB_API_KEY
    }

    params = {
        "ipAddress": validation["ip_address"],
        "maxAgeInDays": 90
    }

    # Step 5: Contact AbuseIPDB
    try:
        response = requests.get(
            ABUSEIPDB_API_URL,
            headers=headers,
            params=params,
            timeout=10
        )

        response.raise_for_status()

        result = response.json()

        if not isinstance(result, dict):
            raise ValueError("Unexpected AbuseIPDB response format.")

        data = result.get("data")

        if not isinstance(data, dict):
            raise ValueError("Unexpected AbuseIPDB response format.")

        # Step 6: Validate confidence score
        if "abuseConfidenceScore" not in data:
            raise ValueError("Missing abuse confidence score.")

        score = data["abuseConfidenceScore"]

        if (
            not isinstance(score, int)
            or isinstance(score, bool)
            or not 0 <= score <= 100
        ):
            raise ValueError("Invalid abuse confidence score.")

        # Step 7: Classify threat level
        if score >= 75:
            threat_level = "HIGH"
        elif score >= 25:
            threat_level = "MEDIUM"
        else:
            threat_level = "LOW"

        # Step 8: Return threat intelligence results
        return {
            "ip_address": validation["ip_address"],
            "valid": True,
            "lookup_performed": True,
            "threat_level": threat_level,
            "abuse_confidence_score": score,
            "country_code": data.get("countryCode"),
            "isp": data.get("isp"),
            "total_reports": data.get("totalReports"),
            "source": "AbuseIPDB",
            "lookup_timestamp": lookup_timestamp,
            "message": "Threat intelligence lookup completed."

        }

    except requests.RequestException:
        return {
            "ip_address": validation["ip_address"],
            "valid": True,
            "lookup_performed": False,
            "threat_level": "UNKNOWN",
            "lookup_timestamp": lookup_timestamp,
            "message": "AbuseIPDB request failed or timed out."
        }

    except (ValueError, TypeError):
        return {
            "ip_address": validation["ip_address"],
            "valid": True,
            "lookup_performed": False,
            "threat_level": "UNKNOWN",
            "lookup_timestamp": lookup_timestamp,
            "message": "AbuseIPDB returned an invalid response."
        }
