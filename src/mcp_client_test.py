import asyncio
import sys

from mcp import Client, StdioServerParameters


def display_result(result):
    print("Is error:", result.is_error)

    print("\nStructured content:")
    print(result.structured_content)

    print("\nText/content blocks:")

    for block in result.content:
        if hasattr(block, "text"):
            print(block.text)
        else:
            print(block)


async def main():

    server_parameters = StdioServerParameters(
        command=sys.executable,
        args=["-m", "src.mcp_server"]
    )

    print("Connecting to Sentinel AI MCP server...")

    async with Client(server_parameters) as client:

        print("\nMCP connection established!")

        tools = await client.list_tools()

        print("\n===== AVAILABLE MCP TOOLS =====")

        for tool in tools.tools:
            print("-", tool.name)

        print("\n===== AUTH LOG ANALYZER =====")

        result = await client.call_tool(
            "analyze_auth_logs_tool",
            {}
        )

        display_result(result)

        print("\n===== SECURITY SUMMARY =====")

        summary = await client.call_tool(
            "get_security_summary",
            {}
        )

        display_result(summary)


if __name__ == "__main__":
    asyncio.run(main())
