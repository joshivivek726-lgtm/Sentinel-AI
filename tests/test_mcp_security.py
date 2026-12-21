import asyncio
import sys
import json

from pathlib import Path
from src.security_analyzer import LOG_FILE
from mcp import Client, StdioServerParameters


def test_mcp_tools_are_registered():
    """Verify that Sentinel AI exposes its approved MCP tools."""

    async def check_tools():

        server_parameters = StdioServerParameters(
            command=sys.executable,
            args=["-m", "src.mcp_server"]
        )

        async with Client(server_parameters) as client:

            result = await client.list_tools()

            tool_names = [
                tool.name for tool in result.tools
            ]

            assert "analyze_auth_logs_tool" in tool_names
            assert "get_security_summary" in tool_names

    asyncio.run(check_tools())



def test_mcp_security_summary():
    """Verify that the MCP security summary is accurate."""

    async def check_summary():
        server_parameters = StdioServerParameters(
            command=sys.executable,
            args=["-m", "src.mcp_server"]
        )

        async with Client(server_parameters) as client:
            result = await client.call_tool(
                "get_security_summary",
                {}
            )

            assert result.is_error is False

            response = json.loads(result.content[0].text)

            assert response["success"] is True
            assert response["total_events"] == 12
            assert response["total_suspicious_sources"] == 2
            assert response["high_risk_sources"] == 1
            assert response["low_risk_sources"] == 1

            # Verify MFA monitoring.
            assert response["total_mfa_failed"] == 3
            assert response["total_mfa_successful"] == 1

    asyncio.run(check_summary())



def test_mcp_handles_missing_log_file_safely():
    """Verify that missing-file errors do not expose local paths."""

    backup_file = LOG_FILE.with_suffix(".jsonl.test-backup")

    assert LOG_FILE.exists(), "Original log file is missing"
    assert not backup_file.exists(), "Backup file already exists"

    LOG_FILE.rename(backup_file)

    try:

        async def check_error():

            server_parameters = StdioServerParameters(
                command=sys.executable,
                args=["-m", "src.mcp_server"]
            )

            async with Client(server_parameters) as client:

                result = await client.call_tool(
                    "analyze_auth_logs_tool",
                    {}
                )

                assert result.is_error is False

                response = json.loads(result.content[0].text)

                assert response["success"] is False

                assert response["error"] == (
                    "Approved authentication log file could not be read."
                )

                assert str(LOG_FILE.parent) not in response["error"]

        asyncio.run(check_error())

    finally:
        backup_file.rename(LOG_FILE)