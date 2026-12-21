from mcp.server import MCPServer

from src.security_analyzer import analyze_auth_logs


# Create the MCP server
mcp = MCPServer("Sentinel-AI-Security-Server")


@mcp.tool()
def analyze_auth_logs_tool() -> dict:
    """
    Analyze the approved authentication log file.
    Returns failed login counts, MFA findings, and risk classifications.
    This tool has read-only access.
    """
    return analyze_auth_logs()


@mcp.tool()
def get_security_summary() -> dict:
    """
    Return a summary of authentication and MFA security findings.
    """
    report = analyze_auth_logs()

    if not report["success"]:
        return report

    findings = report["failed_login_sources"]

    high_risk = [
        item for item in findings
        if item["risk"] == "HIGH"
    ]

    low_risk = [
        item for item in findings
        if item["risk"] == "LOW"
    ]

    return {
        "success": True,
        "total_events": report["total_events"],
        "total_suspicious_sources": len(findings),
        "high_risk_sources": len(high_risk),
        "low_risk_sources": len(low_risk),
        "findings": findings,

        # MFA monitoring
        "total_mfa_failed": report["total_mfa_failed"],
        "total_mfa_successful": report["total_mfa_successful"],
        "mfa_findings": report["mfa_findings"],
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
