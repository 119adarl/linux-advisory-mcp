"""Command line: linux-advisory-mcp sync | serve | status."""

from __future__ import annotations

import argparse
import json
import sys

from .store import RELEASES, Store, StoreError, default_db_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="linux-advisory-mcp", description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("sync", help="download and index the public AlmaLinux errata feed")
    p.add_argument("--release", action="append", choices=RELEASES, help="repeatable; default 9")
    sub.add_parser("status", help="show what is indexed")
    sub.add_parser("serve", help="run the MCP server over stdio")
    args = parser.parse_args(argv)

    if args.cmd == "sync":
        store = Store(default_db_path())
        for release in args.release or ["9"]:
            try:
                print(f"AlmaLinux {release}: indexed {store.sync(release)} advisories", file=sys.stderr)
            except StoreError as exc:
                print(f"AlmaLinux {release}: {exc}", file=sys.stderr)
                return 1
        return 0
    if args.cmd == "status":
        status = Store(default_db_path()).status()
        print(json.dumps(status, indent=2))
        if not status:
            print("Nothing is indexed yet. Run `linux-advisory-mcp sync --release 9` first.", file=sys.stderr)
        return 0
    if args.cmd == "serve":
        from .server import build_server
        build_server().run()  # stdio transport
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
