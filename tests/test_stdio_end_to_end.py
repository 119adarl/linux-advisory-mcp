"""Start the real server as a subprocess and talk to it over stdio, as an MCP client would."""

import asyncio
import json
import os
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters, stdio_client

from advisory_mcp.store import Store

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "errata-sample.json"


async def _session(tmp_path, fn):
    Store(tmp_path / "advisories.db").load("9", json.loads(FIXTURE.read_text()), "fixture")
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "advisory_mcp.cli", "serve"],
        env={**os.environ, "ADVISORY_MCP_DIR": str(tmp_path), "PYTHONPATH": str(ROOT / "src")})
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await fn(session)


def test_list_and_call_over_stdio(tmp_path):
    async def scenario(session):
        tools = await session.list_tools()
        ok = await session.call_tool("check_package", {"release": "9", "installed": "openssh-server-8.7p1-9.el9.x86_64"})
        bad = await session.call_tool("search_advisories", {"release": "8"})
        return tools, ok, bad

    tools, ok, bad = asyncio.run(_session(tmp_path, scenario))
    assert len(tools.tools) == 6
    data = json.loads(ok.content[0].text)
    assert not ok.is_error and data["outstanding"][0]["advisory"] == "ALSA-2024:4312"
    assert bad.is_error and "sync --release 8" in bad.content[0].text
