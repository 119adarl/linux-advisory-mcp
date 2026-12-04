import asyncio
import json
from pathlib import Path

import pytest

from advisory_mcp.server import build_server
from advisory_mcp.store import Store

FIXTURE = Path(__file__).parent / "fixtures" / "errata-sample.json"


@pytest.fixture()
def server():
    store = Store()
    store.load("9", json.loads(FIXTURE.read_text()), "fixture")
    return build_server(store)


def call(server, name, args):
    return asyncio.run(server.call_tool(name, args))


def payload(result):
    """Tool results come back as content blocks (and structured content); read the JSON text."""
    blocks = result[0] if isinstance(result, tuple) else getattr(result, "content", result)
    return json.loads(blocks[0].text)


def test_tools_are_listed_with_descriptions(server):
    tools = asyncio.run(server.list_tools())
    assert {t.name for t in tools} == {"data_status", "get_advisory", "search_advisories", "find_cve",
                                       "check_package", "check_host"}
    assert all(t.description for t in tools)


def test_check_package_over_mcp(server):
    data = payload(call(server, "check_package", {"release": "9", "installed": "openssl-libs-3.0.1-23.el9_0.x86_64"}))
    assert data["outstanding_count"] == 2 and data["update_to_at_least"] == "1:3.0.1-43.el9_0"


def test_find_cve_over_mcp(server):
    data = payload(call(server, "find_cve", {"cve_id": "CVE-2024-6387"}))
    assert data["fixes"][0]["advisory"] == "ALSA-2024:4312"


def test_errors_reach_the_client_as_tool_errors(server):
    with pytest.raises(Exception, match="sync"):
        call(server, "search_advisories", {"release": "8"})
