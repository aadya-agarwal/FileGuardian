#!/usr/bin/env python3
"""
FileGuardian CLI – Terminal interface for real-time file event monitoring.

Usage:
    python3 fileguardian_cli.py [watch_dir]

All values come from the real OS. Nothing is fabricated.
"""
import os
import sys
import time
import signal
import argparse
import logging
from datetime import datetime

# Ensure project root on path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import config
from database import db
from core import monitor, policy_engine

# ─── ANSI Colors ──────────────────────────────────────────────────────────────
class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    BLUE   = "\033[94m"
    PURPLE = "\033[95m"
    CYAN   = "\033[96m"
    WHITE  = "\033[97m"
    DIM    = "\033[2m"

# ─── Output setup ─────────────────────────────────────────────────────────────
def _configure_output() -> None:
    """
    Make output safe and prompt everywhere, not only in an interactive terminal.
    When stdout is piped or redirected on Windows, Python falls back to the legacy
    cp1252 encoding, which cannot encode the box-drawing characters used below, so
    every event display used to raise (and was silently swallowed). Force UTF-8 and
    flush each line so piped output (logs, CI, `| tee`) appears immediately.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
        except (AttributeError, ValueError):
            pass


def _use_color(no_color_flag: bool) -> bool:
    # https://no-color.org: any non-empty NO_COLOR disables colour; so does a non-terminal stdout
    return not (no_color_flag or os.environ.get("NO_COLOR") or not sys.stdout.isatty())


# ─── Suppress logging noise for CLI mode ─────────────────────────────────────
logging.basicConfig(level=logging.WARNING)

# ─── Event display ────────────────────────────────────────────────────────────
_event_count = 0
_suspicious_count = 0

def display_event(ev: dict):
    global _event_count, _suspicious_count
    _event_count += 1
    if ev.get("status") == "SUSPICIOUS":
        _suspicious_count += 1

    ts   = datetime.fromtimestamp(ev.get("timestamp", time.time())).strftime("%H:%M:%S.%f")[:-3]
    op   = ev.get("operation", "?")
    path = ev.get("file_path", "?")
    pid  = ev.get("pid") or "?"
    proc = ev.get("process_name") or "?"
    user = ev.get("username") or "?"
    uid  = ev.get("uid", -1)
    perm = ev.get("permissions") or "?"
    stat = ev.get("status", "NORMAL")
    sev  = ev.get("severity", "")
    reas = ev.get("reason", "")

    # Color selection
    if stat == "SUSPICIOUS":
        stat_color = C.RED
        border_color = C.RED
    else:
        stat_color = C.GREEN
        border_color = C.CYAN

    op_colors = {
        "CREATE": C.GREEN, "MODIFY": C.BLUE, "DELETE": C.RED,
        "RENAME": C.PURPLE, "WRITE": C.CYAN, "CHMOD": C.YELLOW,
    }
    op_color = op_colors.get(op, C.WHITE)

    print(f"\n{border_color}{'─'*56}{C.RESET}")
    print(f"{C.BOLD}{'FILEGUARDIAN':^56}{C.RESET}")
    print(f"{border_color}{'─'*56}{C.RESET}")
    print(f"  {'Time':<13}: {C.DIM}{ts}{C.RESET}")
    print(f"  {'File':<13}: {C.CYAN}{path}{C.RESET}")
    print(f"  {'Operation':<13}: {op_color}{C.BOLD}{op}{C.RESET}")
    print(f"  {'Process':<13}: {C.WHITE}{proc}{C.RESET}")
    print(f"  {'PID':<13}: {C.YELLOW}{pid}{C.RESET}")
    print(f"  {'User':<13}: {C.WHITE}{user}{C.RESET}")
    print(f"  {'UID':<13}: {C.DIM}{uid}{C.RESET}")
    print(f"  {'Permission':<13}: {C.PURPLE}{perm}{C.RESET}")
    print(f"  {'Status':<13}: {stat_color}{C.BOLD}{stat}{C.RESET}", end="")
    if sev:
        print(f"  [{sev}]", end="")
    print()
    if reas:
        print(f"  {'Reason':<13}: {C.RED}{reas}{C.RESET}")
    print(f"  {'Owner':<13}: {ev.get('owner') or '?'} / {ev.get('grp') or '?'}")
    print(f"  {'Octal':<13}: {ev.get('perm_octal') or '?'}")
    if ev.get("sha256"):
        print(f"  {'SHA-256':<13}: {C.DIM}{ev.get('sha256')[:16]}…{C.RESET}")
    if ev.get("attribution_confidence"):
        print(f"  {'Attribution':<13}: {C.DIM}{ev.get('attribution_confidence')}{C.RESET}")
    print(f"  {'Source':<13}: {ev.get('source', 'watchdog')}")
    print(f"{border_color}{'─'*56}{C.RESET}", flush=True)


# ─── Status line (periodically printed) ──────────────────────────────────────
def status_line(watch_dir: str):
    perf = monitor.get_perf_stats()
    stats = db.get_event_stats()
    print(
        f"\r{C.DIM}[FileGuardian] Watching: {watch_dir} | "
        f"Total: {stats['total']} | Suspicious: {stats['suspicious']} | "
        f"CPU: {perf['cpu_pct']}% | Mem: {perf['mem_mb']}MB{C.RESET}",
        end="", flush=True
    )


# ─── Main ─────────────────────────────────────────────────────────────────────
def main(argv=None):
    parser = argparse.ArgumentParser(
        description="FileGuardian CLI – Real-time file change monitor"
    )
    parser.add_argument("watch_dir", nargs="?",
                        default=config.DEFAULT_WATCH_DIR,
                        help="Directory to monitor (default: ~/FileGuardianDemo)")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable colors (also automatic when output is not a terminal or NO_COLOR is set)")
    parser.add_argument("--duration", type=float, default=None, metavar="SECONDS",
                        help="Stop automatically after this many seconds (useful for scripts)")
    args = parser.parse_args(argv)

    _configure_output()
    if not _use_color(args.no_color):
        for attr in vars(C):
            if not attr.startswith("_"):
                setattr(C, attr, "")

    watch_dir = os.path.abspath(os.path.expanduser(args.watch_dir))

    print(f"\n{C.BOLD}{C.CYAN}FileGuardian – File Change Monitor (CLI){C.RESET}")
    print(f"{C.DIM}Platform: {config.IS_LINUX and 'Linux (inotify)' or 'Windows (ReadDirectoryChangesW)'}{C.RESET}")
    print(f"Watch dir: {C.CYAN}{watch_dir}{C.RESET}")
    print(f"Database:  {C.CYAN}{config.DB_PATH}{C.RESET}")
    print(f"{C.DIM}Starting...{C.RESET}")

    # Init DB and policies
    db.init_db()
    policy_engine.refresh_rules_from_db()

    # Register CLI callback
    monitor.add_event_callback(display_event)

    # Start monitoring
    try:
        monitor.start_monitoring(watch_dir)
    except Exception as exc:
        print(f"{C.RED}Failed to start monitoring: {exc}{C.RESET}")
        sys.exit(1)
    # Only now: whoever reads this may rely on the next change being seen
    print(f"{C.DIM}Watching. Press Ctrl+C to stop.{C.RESET}\n")

    def _shutdown():
        print(f"\n\n{C.YELLOW}FileGuardian CLI stopping…{C.RESET}")
        monitor.stop_monitoring()
        print(f"\nTotal events: {_event_count} | Suspicious: {_suspicious_count}")

    # Handle Ctrl+C gracefully
    def _stop(sig, frame):
        _shutdown()
        sys.exit(0)

    signal.signal(signal.SIGINT,  _stop)
    signal.signal(signal.SIGTERM, _stop)

    # Keep alive, print a status line every 30 s, optionally stop after --duration
    deadline = time.monotonic() + args.duration if args.duration else None
    next_status = time.monotonic() + 30
    while deadline is None or time.monotonic() < deadline:
        time.sleep(0.2)
        if time.monotonic() >= next_status:
            status_line(watch_dir)
            next_status += 30
    _shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
