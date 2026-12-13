#!/usr/bin/env python3
"""
Check FileGuardian's history for tampering, without the dashboard.

A compromised server could show a green tick for anything. For an answer you can rely on,
copy the database to a computer you trust and run this there with your verification key:

    python scripts/verify_log.py copy/fileguardian.db --key

Without --key it finds edits by somebody who did not recalculate the log; with the key also
edits by somebody who did. Without a file it checks this installation's own database.
It only reads. Exit code: 0 nothing wrong, 1 tampered with, 2 could not check.
For --key the key is asked for without showing it, or read from standard input if piped.
"""
import argparse
import getpass
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database import seal        # noqa: E402  (standard library only: no settings, no installation needed)


def _time(epoch) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if epoch else "never"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Check FileGuardian's history for tampering.")
    parser.add_argument("database", nargs="?", help="path to fileguardian.db (default: this installation's)")
    parser.add_argument("--key", action="store_true", help="also check every signature with your verification key")
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")

    path = args.database
    if path is None:
        import config
        path = config.DB_PATH
    if not os.path.isfile(path):
        print(f"No database at {path}", file=sys.stderr)
        return 2
    key = None
    if args.key:
        try:
            key = seal.parse_key(getpass.getpass("Verification key: ") if sys.stdin.isatty() else sys.stdin.readline())
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 2

    key_state = seal.KeyFile(path).read()
    try:
        conn = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, isolation_level=None)
        try:
            conn.execute("BEGIN")
            result = seal.verify(conn, key_state, key)
        finally:
            conn.close()
    except sqlite3.Error as exc:
        print(f"Cannot check this database: {exc}", file=sys.stderr)
        return 2

    print(f"Database:        {path}")
    print(f"History sealed:  since {_time(result['started_at'])}, last entry {_time(result['last_entry_at'])}")
    print(f"Checked:         {result['records_checked']:,} records, {result['entries']:,} log entries, "
          f"{result['signatures_checked']:,} signatures")
    if key_state is None:
        print("Note:            no .seal_key next to it, so entries cut off the very end would not be noticed")
    for notice in result["notices"]:
        print(f"Note:            {_time(notice['at'])}: {notice['text']}")
    for problem in result["problems"]:
        print(("REVIEWED:        " if problem["reviewed"] else "PROBLEM:         ") + problem["text"])
    print("\nNothing wrong found." if result["ok"] else "\nPROBLEMS FOUND: the history was changed outside FileGuardian, or records were lost.")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
