"""Review one stopped CEF worker locally. This command never opens a network connection."""

import argparse
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

from agent_honeypot.cef_ledger import CefLedger
from agent_honeypot.collectors import NAME


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stream", choices=("events", "alerts"))
    parser.add_argument("--receiver", help="Named receiver. Omit for XSIAM.")
    parser.add_argument("--attempt", help="Exact attempt identifier from a prior inspection")
    parser.add_argument("--decision", choices=("received", "retry"))
    args = parser.parse_args()
    if (args.attempt is None) != (args.decision is None):
        parser.error("Provide both --attempt and --decision to resolve a record")
    folder = Path.home() / ".local/share/north-quay"
    if args.receiver is not None:
        if not NAME.fullmatch(args.receiver):
            parser.error("Invalid receiver name")
        folder = folder / "receivers" / args.receiver
    path = folder / f"http-{args.stream}.db"
    if not path.is_file() or path.is_symlink():
        parser.error("No regular delivery ledger for this stream")
    os.umask(0o077)
    with closing(CefLedger(path)) as ledger:
        if args.decision:
            ledger.resolve(args.attempt, args.decision)
        print(
            json.dumps(
                {
                    "receiver": args.receiver or "default XSIAM",
                    "stream": args.stream,
                    "cursor": ledger.cursor(),
                    "pending": ledger.head(),
                    "continuity": ledger.continuity(),
                    "decisions": ledger.db.execute("SELECT count(*) FROM decisions").fetchone()[0],
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    try:
        main()
    except BlockingIOError:
        raise SystemExit("Ledger locked. Stop this receiver before review.") from None
    except (ValueError, sqlite3.Error, OSError):
        raise SystemExit("Review failed. Check the stream, ledger and current attempt.") from None
