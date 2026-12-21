import ipaddress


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
