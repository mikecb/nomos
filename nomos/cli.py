"""Command line. Only what exists so far: the schema and the load test."""

from __future__ import annotations

import argparse
import os
import sys

from nomos.store import Store


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="nomos")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-db", help="create the fact store's tables")
    sub.add_parser("counts", help="row counts of the main tables")
    args = ap.parse_args(argv)

    dsn = os.environ.get("NOMOS_DATABASE_URL")
    if not dsn:
        print("NOMOS_DATABASE_URL is not set", file=sys.stderr)
        return 2
    store = Store(dsn)
    if args.cmd == "init-db":
        store.init_schema()
    elif args.cmd == "counts":
        for name, n in store.counts().items():
            print(f"{name:16} {n}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
