"""``strix disposition`` — manage human dispositions on persistent findings."""

from __future__ import annotations

import argparse
import sys

from strix.report.history import (
    DISPOSITIONS,
    findings_with_disposition,
    load_history,
    set_disposition,
)


def run_disposition(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="strix disposition")
    sub = parser.add_subparsers(dest="action")

    ls = sub.add_parser("list", help="list findings and their dispositions")
    ls.add_argument("--disposition", choices=sorted(DISPOSITIONS), help="filter by disposition")

    st = sub.add_parser("set", help="set a disposition on a finding")
    st.add_argument("fingerprint")
    st.add_argument("disposition", choices=sorted(DISPOSITIONS))
    st.add_argument("--reason", default="")
    st.add_argument("--by", default="")

    cl = sub.add_parser("clear", help="remove a disposition")
    cl.add_argument("fingerprint")

    args = parser.parse_args(argv)
    if args.action is None:
        parser.print_help()
        return 0

    if args.action == "list":
        entries = (
            findings_with_disposition(args.disposition) if args.disposition else load_history()
        )
        for fp, entry in entries.items():
            disp = entry.get("disposition") or "-"
            runs = entry.get("run_count", 0)
            # An entry re-keyed to an asset fingerprint stays listed, pointing at its successor.
            moved = f"  -> {entry['superseded_by']}" if entry.get("superseded_by") else ""
            print(f"{fp}  {disp:16s}  runs={runs}  last={entry.get('last_seen', '?')}{moved}")
        if not entries:
            print("(no entries)")
        return 0

    if args.action == "set":
        if not set_disposition(args.fingerprint, args.disposition, args.reason, args.by):
            print(f"fingerprint {args.fingerprint} not found in history", file=sys.stderr)
            return 1
        print(f"{args.fingerprint} -> {args.disposition}")
        return 0

    if args.action == "clear":
        if not set_disposition(args.fingerprint, None):
            print(f"fingerprint {args.fingerprint} not found in history", file=sys.stderr)
            return 1
        print(f"{args.fingerprint} -> (cleared)")
        return 0

    return 0
