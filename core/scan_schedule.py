"""
FileGuardian – integrity scans by themselves. Live monitoring only sees what happens while it
runs; a scan also finds what was changed while FileGuardian or the computer was off.
"""
import logging
import threading
import time
from typing import Optional

from core import fim, monitor
from database import db

logger = logging.getLogger(__name__)

SETTING = "scan_every_minutes"         # 0: only when somebody asks
MAX_MINUTES = 30 * 24 * 60
_MAX_ALERTS = 20                       # per scan; the rest is summed up

_ALERTS = {"HASH_MISMATCH": ("MODIFY", "FIM_HASH_MISMATCH", "CRITICAL"),
           "FILE_DELETED": ("DELETE", "FIM_FILE_DELETED", "CRITICAL"),
           "METADATA_DRIFT": ("CHMOD", "FIM_METADATA_DRIFT", "HIGH")}

_reported: set = set()                 # (path, problem, content) from the scan before: alert once
_thread: Optional[threading.Thread] = None
_stop = threading.Event()


def every_minutes() -> int:
    try:
        return max(0, int(db.get_policy_config().get(SETTING) or 0))
    except (TypeError, ValueError):
        return 0


def next_run() -> Optional[float]:
    """When the next scan is due, or None if scheduled scans are off or nothing is baselined."""
    minutes = every_minutes()
    if not minutes or not db.get_fim_baseline():
        return None
    last = db.get_fim_scans(limit=1)
    return (last[0]["timestamp"] if last else 0) + minutes * 60


def run_scan() -> dict:
    """Scan now and raise an alert for everything that was not wrong at the previous scan."""
    global _reported
    result = fim.run_full_fim_scan()
    problems = {(v["file_path"], v["status"], v.get("current_hash")): v for v in result["violations"] if v["status"] in _ALERTS}
    fresh = [v for key, v in problems.items() if key not in _reported]
    _reported = set(problems)
    for v in fresh[:_MAX_ALERTS]:
        operation, rule_id, severity = _ALERTS[v["status"]]
        monitor.record_own_action(v["file_path"], operation, f"Found by a scheduled scan: {v['reason']}", rule_id, severity)
    if len(fresh) > _MAX_ALERTS:
        monitor.record_own_action(monitor.get_watch_dir() or "/", "MODIFY",
                                  f"Found by a scheduled scan: {len(fresh) - _MAX_ALERTS} more files do not match the baseline",
                                  "FIM_HASH_MISMATCH", "CRITICAL")
    return result


def _run() -> None:
    while not _stop.wait(5):
        try:
            due = next_run()
            if due is not None and time.time() >= due:
                logger.info("Scheduled integrity scan: %s", run_scan()["summary"])
        except Exception:
            logger.exception("The scheduled integrity scan failed")
            _stop.wait(60)


def start() -> None:
    global _thread
    if _thread is None or not _thread.is_alive():
        _stop.clear()
        _thread = threading.Thread(target=_run, daemon=True, name="scan-schedule")
        _thread.start()


def stop() -> None:
    global _thread
    _stop.set()
    if _thread is not None:
        _thread.join(timeout=3)
        _thread = None
