"""Local SQLite index of the AlmaLinux errata feed, and the queries the tools run."""

from __future__ import annotations

import json
import os
import sqlite3
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .rpmver import EVR, Package, compare_evr, parse_nevra

FEED_URL = "https://errata.almalinux.org/{release}/errata.json"
RELEASES = ("8", "9", "10")
SEVERITY_ORDER = {"Critical": 0, "Important": 1, "Moderate": 2, "Low": 3, "None": 4}

SCHEMA = """
CREATE TABLE IF NOT EXISTS advisories (
    id TEXT NOT NULL, release TEXT NOT NULL, type TEXT, severity TEXT, title TEXT,
    issued TEXT, updated TEXT, description TEXT,
    PRIMARY KEY (id, release)
);
CREATE TABLE IF NOT EXISTS packages (
    advisory_id TEXT NOT NULL, release TEXT NOT NULL, name TEXT NOT NULL, epoch INTEGER NOT NULL,
    version TEXT NOT NULL, rel TEXT NOT NULL, arch TEXT NOT NULL, module TEXT
);
CREATE INDEX IF NOT EXISTS packages_name ON packages (release, name);
CREATE INDEX IF NOT EXISTS packages_advisory ON packages (advisory_id, release);
CREATE TABLE IF NOT EXISTS cves (advisory_id TEXT NOT NULL, release TEXT NOT NULL, cve TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS cves_cve ON cves (cve);
CREATE INDEX IF NOT EXISTS cves_advisory ON cves (advisory_id, release);
CREATE TABLE IF NOT EXISTS sync_state (release TEXT PRIMARY KEY, synced_at TEXT, advisories INTEGER, source TEXT);
"""


class StoreError(ValueError):
    """A problem the caller can fix. The message is returned to the model as a tool error."""


def default_db_path() -> Path:
    base = os.environ.get("ADVISORY_MCP_DIR") or Path.home() / ".cache" / "linux-advisory-mcp"
    return Path(base) / "advisories.db"


def _date(value) -> str | None:
    if isinstance(value, dict) and "$date" in value:
        return datetime.fromtimestamp(value["$date"] / 1000, tz=timezone.utc).date().isoformat()
    return str(value)[:10] if value else None


class Store:
    def __init__(self, path: str | Path = ":memory:") -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path), check_same_thread=False)  # callers serialise access
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    # ---- loading ---------------------------------------------------------------------------

    def load(self, release: str, entries: list[dict], source: str) -> int:
        """Replace everything stored for one release with the given feed entries."""
        _check_release(release)
        c = self.conn
        with c:
            for table in ("advisories", "packages", "cves"):
                c.execute(f"DELETE FROM {table} WHERE release = ?", (release,))
            for e in entries:
                aid = e["updateinfo_id"]
                c.execute("INSERT OR REPLACE INTO advisories VALUES (?,?,?,?,?,?,?,?)",
                          (aid, release, e.get("type"), e.get("severity"), e.get("title"),
                           _date(e.get("issued_date")), _date(e.get("updated_date")), e.get("description")))
                pkglist = e.get("pkglist") or {}
                module = pkglist.get("module") or {}
                module_label = f"{module.get('name')}:{module.get('stream')}" if module.get("name") else None
                seen = set()
                for p in pkglist.get("packages", []):
                    key = (p["name"], p.get("epoch") or "0", p["version"], p["release"], p.get("arch", ""))
                    if key in seen:
                        continue
                    seen.add(key)
                    c.execute("INSERT INTO packages VALUES (?,?,?,?,?,?,?,?)",
                              (aid, release, p["name"], int(p.get("epoch") or 0), p["version"], p["release"],
                               p.get("arch", ""), module_label))
                for cve in sorted({r["id"] for r in e.get("references", []) if r.get("type") == "cve"}):
                    c.execute("INSERT INTO cves VALUES (?,?,?)", (aid, release, cve))
            c.execute("INSERT OR REPLACE INTO sync_state VALUES (?,?,?,?)",
                      (release, datetime.now(timezone.utc).isoformat(timespec="seconds"), len(entries), source))
        return len(entries)

    def sync(self, release: str, url: str | None = None) -> int:
        """Download the public errata feed for a release and index it."""
        _check_release(release)
        url = url or FEED_URL.format(release=release)
        request = urllib.request.Request(url, headers={"User-Agent": "linux-advisory-mcp"})
        try:
            with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310 - fixed https URL
                entries = json.load(response)
        except (OSError, ValueError) as exc:  # no network, DNS failure, timeout, HTTP error, truncated JSON
            reason = getattr(exc, "reason", None) or exc
            raise StoreError(f"could not download {url}: {reason}") from exc
        return self.load(release, entries, url)

    # ---- queries ---------------------------------------------------------------------------

    def status(self) -> list[dict]:
        return [dict(r) for r in self.conn.execute("SELECT * FROM sync_state ORDER BY release")]

    def _require(self, release: str) -> None:
        _check_release(release)
        if not self.conn.execute("SELECT 1 FROM sync_state WHERE release = ?", (release,)).fetchone():
            raise StoreError(f"no data for AlmaLinux {release}; run `linux-advisory-mcp sync --release {release}`")

    def _cves(self, advisory_id: str, release: str) -> list[str]:
        return [r["cve"] for r in self.conn.execute(
            "SELECT cve FROM cves WHERE advisory_id = ? AND release = ? ORDER BY cve", (advisory_id, release))]

    def _summary(self, row: sqlite3.Row) -> dict:
        return {"id": row["id"], "severity": row["severity"], "type": row["type"], "title": row["title"],
                "issued": row["issued"], "cves": self._cves(row["id"], row["release"])}

    def advisory(self, advisory_id: str, release: str | None = None) -> dict:
        advisory_id = advisory_id.strip().upper()
        rows = self.conn.execute("SELECT * FROM advisories WHERE id = ?" + (" AND release = ?" if release else ""),
                                 (advisory_id, release) if release else (advisory_id,)).fetchall()
        if not rows:
            raise StoreError(f"advisory {advisory_id} not found in synced data")
        row = rows[0]
        fixed: dict[str, str] = {}
        for p in self.conn.execute("SELECT * FROM packages WHERE advisory_id = ? AND release = ?",
                                   (row["id"], row["release"])):
            evr = EVR(p["epoch"], p["version"], p["rel"])
            if p["name"] not in fixed or compare_evr(evr, _parse_stored(fixed[p["name"]])) > 0:
                fixed[p["name"]] = str(evr)
        out = self._summary(row)
        out.update({"release": row["release"], "updated": row["updated"],
                    "description": (row["description"] or "")[:1500],
                    "fixed_packages": dict(sorted(fixed.items())[:80]), "fixed_package_count": len(fixed)})
        return out

    def search(self, release: str, *, package: str | None = None, severity: str | None = None,
               since: str | None = None, text: str | None = None, limit: int = 20) -> dict:
        self._require(release)
        where, params = ["a.release = ?"], [release]
        if package:
            where.append("EXISTS (SELECT 1 FROM packages p WHERE p.advisory_id = a.id AND p.release = a.release"
                         " AND p.name = ?)")
            params.append(package)
        if severity:
            if severity.capitalize() not in SEVERITY_ORDER:
                raise StoreError(f"severity must be one of {list(SEVERITY_ORDER)}")
            where.append("a.severity = ?")
            params.append(severity.capitalize())
        if since:
            try:
                datetime.strptime(since, "%Y-%m-%d")
            except ValueError:
                raise StoreError("since must be a date like 2026-01-31") from None
            where.append("a.issued >= ?")
            params.append(since)
        if text:
            where.append("(a.title LIKE ? OR a.description LIKE ?)")
            params += [f"%{text}%", f"%{text}%"]
        sql = f"FROM advisories a WHERE {' AND '.join(where)}"
        total = self.conn.execute(f"SELECT COUNT(*) {sql}", params).fetchone()[0]
        rows = self.conn.execute(f"SELECT a.* {sql} ORDER BY a.issued DESC, a.id DESC LIMIT ?",
                                 [*params, max(1, min(limit, 50))]).fetchall()
        return {"total_matching": total, "advisories": [self._summary(r) for r in rows]}

    def cve(self, cve_id: str) -> dict:
        cve_id = cve_id.strip().upper()
        rows = self.conn.execute(
            "SELECT a.* FROM cves c JOIN advisories a ON a.id = c.advisory_id AND a.release = c.release"
            " WHERE c.cve = ? ORDER BY a.release, a.issued", (cve_id,)).fetchall()
        synced = [s["release"] for s in self.status()]
        if not rows:
            return {"cve": cve_id, "found": False, "releases_checked": synced,
                    "note": "No advisory in the synced data references this CVE. That does not prove the "
                            "release is unaffected: a fix may be pending, or the CVE may not apply."}
        out = []
        for row in rows:
            full = self.advisory(row["id"], row["release"])
            out.append({"release": row["release"], "advisory": row["id"], "severity": row["severity"],
                        "issued": row["issued"], "title": row["title"],
                        "fixed_packages": dict(list(full["fixed_packages"].items())[:25]),
                        "fixed_package_count": full["fixed_package_count"]})
        return {"cve": cve_id, "found": True, "releases_checked": synced, "fixes": out}

    def outstanding(self, release: str, pkg: Package) -> list[dict]:
        """Advisories that ship a newer build of this package than the installed one."""
        rows = self.conn.execute(
            "SELECT p.*, a.severity, a.title, a.issued, a.type FROM packages p"
            " JOIN advisories a ON a.id = p.advisory_id AND a.release = p.release"
            " WHERE p.release = ? AND p.name = ?", (release, pkg.name)).fetchall()
        best: dict[str, tuple[EVR, sqlite3.Row]] = {}
        for r in rows:
            if pkg.arch and r["arch"] not in (pkg.arch, "noarch"):
                continue
            evr = EVR(r["epoch"], r["version"], r["rel"])
            if compare_evr(evr, pkg.evr) <= 0:
                continue
            if r["advisory_id"] not in best or compare_evr(evr, best[r["advisory_id"]][0]) > 0:
                best[r["advisory_id"]] = (evr, r)
        out = []
        for aid, (evr, r) in best.items():
            cves = self._cves(aid, release)
            out.append({"advisory": aid, "severity": r["severity"], "type": r["type"], "issued": r["issued"],
                        "title": r["title"], "fixed_in": str(evr), "module": r["module"],
                        "cves": cves[:10], "cve_count": len(cves)})
        out.sort(key=lambda a: (SEVERITY_ORDER.get(a["severity"], 9), a["issued"] or ""), reverse=False)
        return out

    def check_package(self, release: str, nevra: str) -> dict:
        self._require(release)
        try:
            pkg = parse_nevra(nevra)
        except ValueError as exc:
            raise StoreError(f"{exc}. Pass one line of `rpm -qa` output, e.g. openssl-3.0.7-24.el9.x86_64") from None
        known = self.conn.execute("SELECT 1 FROM packages WHERE release = ? AND name = ? LIMIT 1",
                                  (release, pkg.name)).fetchone()
        found = self.outstanding(release, pkg)
        latest = None
        if found:
            newest = found[0]
            for a in found[1:]:
                if compare_evr(_parse_stored(a["fixed_in"]), _parse_stored(newest["fixed_in"])) > 0:
                    newest = a
            latest = newest["fixed_in"]
        return {"package": pkg.name, "installed": str(pkg.evr), "arch": pkg.arch,
                "package_has_advisories": bool(known), "outstanding_count": len(found),
                "update_to_at_least": latest, "outstanding": found[:15],
                "note": None if known else "No advisory in the feed has ever shipped this package name, so "
                                           "nothing can be said about it from this data."}

    def check_host(self, release: str, rpm_qa: str, limit: int = 25) -> dict:
        """Check a whole `rpm -qa` listing. Returns outstanding advisories, most severe first."""
        self._require(release)
        advisories: dict[str, dict] = {}
        unparsed, checked = [], 0
        for line in rpm_qa.splitlines():
            line = line.strip()
            if not line or line.startswith("gpg-pubkey"):
                continue
            try:
                pkg = parse_nevra(line)
            except ValueError:
                unparsed.append(line[:80])
                continue
            checked += 1
            for a in self.outstanding(release, pkg):
                entry = advisories.setdefault(a["advisory"], {**a, "packages": []})
                entry.pop("fixed_in", None)
                entry["packages"].append({"name": pkg.name, "installed": str(pkg.evr), "fixed_in": a["fixed_in"]})
        ordered = sorted(advisories.values(), key=lambda a: (SEVERITY_ORDER.get(a["severity"], 9),
                                                             -(int((a["issued"] or "0").replace("-", "")))))
        for a in ordered:
            a["package_count"] = len(a["packages"])
            a["packages"] = a["packages"][:8]
        return {"packages_checked": checked, "unparsed_lines": unparsed[:10],
                "outstanding_advisories": len(ordered),
                "by_severity": dict(Counter(a["severity"] for a in ordered)),
                "advisories": ordered[:max(1, min(limit, 50))]}


def _parse_stored(text: str) -> EVR:
    epoch = 0
    if ":" in text:
        head, text = text.split(":", 1)
        epoch = int(head)
    version, release = text.rsplit("-", 1)
    return EVR(epoch, version, release)


def _check_release(release: str) -> None:
    if release not in RELEASES:
        raise StoreError(f"release must be one of {list(RELEASES)}")
