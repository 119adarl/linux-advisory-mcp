"""The MCP server: five read-only tools over the local advisory index."""

from __future__ import annotations

import threading

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from .store import Store, StoreError, default_db_path

INSTRUCTIONS = """Answers questions about AlmaLinux security advisories (ALSA), CVEs and fixed package \
versions, from a local index of the public AlmaLinux errata feed. Use check_package or check_host to decide \
whether an installed RPM is behind a security fix: RPM versions do not sort like ordinary strings, and these \
tools apply rpm's own ordering. The data covers advisories that have shipped; absence of an advisory does \
not prove a package is unaffected. Call data_status to see which releases are synced and how fresh they are."""


def build_server(store: Store | None = None) -> MCPServer:
    store = store or Store(default_db_path())
    server = MCPServer("linux-advisory", instructions=INSTRUCTIONS)

    lock = threading.Lock()  # tools may run on worker threads; one SQLite connection is shared

    def guard(fn, *args, **kwargs):
        try:
            with lock:
                return fn(*args, **kwargs)
        except StoreError as exc:
            # An anticipated failure: the model gets is_error=True with this message and can correct itself.
            raise ToolError(str(exc)) from None

    @server.tool()
    def data_status() -> dict:
        """Which AlmaLinux releases are indexed locally, how many advisories each has, and when they were synced."""
        return guard(lambda: {"releases": store.status()})

    @server.tool()
    def get_advisory(advisory_id: str) -> dict:
        """Look up one advisory by id (for example ALSA-2023:5091): severity, CVEs, description, fixed package versions."""
        return guard(store.advisory, advisory_id)

    @server.tool()
    def search_advisories(release: str, package: str | None = None, severity: str | None = None,
                          since: str | None = None, text: str | None = None, limit: int = 20) -> dict:
        """Search advisories for a release ("8", "9" or "10"), newest first.

        Optional filters: exact package name, severity (Critical, Important, Moderate, Low), issued on or
        after a date (YYYY-MM-DD), and text in the title or description.
        """
        return guard(store.search, release, package=package, severity=severity, since=since, text=text, limit=limit)

    @server.tool()
    def find_cve(cve_id: str) -> dict:
        """Find the advisories that fix a CVE (for example CVE-2024-6387) in every synced release, with fixed versions."""
        return guard(store.cve, cve_id)

    @server.tool()
    def check_package(release: str, installed: str) -> dict:
        """Is one installed RPM behind a security fix?

        `installed` is one line of `rpm -qa` output, such as openssl-3.0.7-24.el9.x86_64. Returns the
        advisories that ship a newer build, and the version to update to.
        """
        return guard(store.check_package, release, installed)

    @server.tool()
    def check_host(release: str, rpm_qa_output: str, limit: int = 25) -> dict:
        """Check a whole host: paste the output of `rpm -qa`. Returns outstanding advisories, most severe first."""
        return guard(store.check_host, release, rpm_qa_output, limit)

    return server
