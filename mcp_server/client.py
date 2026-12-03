from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SERVER_PATH = ROOT / "mcp_server" / "server.py"


async def _call_tools_async(flags: list[str], industry: str, counterparties: list[tuple[str, str]]) -> dict[str, Any]:
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    params = StdioServerParameters(command=sys.executable, args=[str(SERVER_PATH)], cwd=str(ROOT))
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            policies = await session.call_tool("search_aml_policies", {"flags": flags, "industry": industry})
            sanctions = []
            for name, country in counterparties:
                res = await session.call_tool("check_sanctions_watchlist", {"counterparty_name": name, "country_code": country})
                sanctions.append(res)
            benchmark = await session.call_tool("get_peer_group_benchmark", {"industry": industry})
            return {
                "policies": policies,
                "sanctions": sanctions,
                "benchmark": benchmark,
            }


def call_mcp_tools(flags: list[str], industry: str, counterparties: list[tuple[str, str]]) -> dict[str, Any] | None:
    """Attempt real MCP client session; return None on failure (fallback)."""
    if os.getenv("MCP_OFFLINE", "").lower() in {"1", "true", "yes"}:
        return None
    try:
        return asyncio.run(_call_tools_async(flags, industry, counterparties))
    except Exception:
        return None
