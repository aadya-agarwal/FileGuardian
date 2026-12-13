"""
FileGuardian – checks its own history (see database/seal.py) and raises an alert if it was
tampered with: when it starts, every hour, and whenever somebody asks.
"""
import logging
import threading
import time
from typing import Optional

import config
from core import monitor
from database import db

logger = logging.getLogger(__name__)

RULE_ID = "LOG_TAMPERED"
CHECK_EVERY_SECS = 3600

_lock = threading.Lock()              # one check at a time; it reads the whole history
_last: Optional[dict] = None
_alerted: set = set()                 # problems already reported since FileGuardian started
_thread: Optional[threading.Thread] = None
_stop = threading.Event()


class OutdatedCheck(Exception):
    """The problems somebody wants to mark as reviewed are no longer the latest ones."""


def check(verification_key: bytes = None) -> dict:
    """Check everything now and raise one alert if there is something new to worry about."""
    global _last
    with _lock:
        started = time.time()
        result = db.check_seals(verification_key)
        result.update(checked_at=started, took_secs=round(time.time() - started, 2),
                      with_key=verification_key is not None)
        _last = result
        fresh = [p for p in result["problems"] if not p["reviewed"] and p["id"] not in _alerted]
        _alerted.update(p["id"] for p in fresh)
    if fresh:
        more = f" (and {len(fresh) - 1} more problems)" if len(fresh) > 1 else ""
        logger.error("The history was tampered with: %s%s", fresh[0]["text"], more)
        monitor.record_own_action(config.DB_PATH, "MODIFY", f"FileGuardian's own history was tampered with: "
                                  f"{fresh[0]['text']}{more}", RULE_ID, "CRITICAL")
    return result


def last_result() -> Optional[dict]:
    return _last


def review(checked_at: float, user: str, note: str) -> int:
    """An administrator has looked into the problems shown to them: stop reporting exactly those."""
    result = _last
    if result is None or result["checked_at"] != checked_at:
        raise OutdatedCheck()
    ids = [p["id"] for p in result["problems"] if not p["reviewed"]]
    if ids:
        db.review_seal_problems(user, note, ids)
        db.add_policy_audit_log("LOG_REVIEW", "history", f"{len(ids)} problems", "reviewed", user=user, reason=note)
        check()
    return len(ids)


def _run() -> None:
    while not _stop.is_set():
        try:
            check()
        except Exception:
            logger.exception("Could not check the history")
        _stop.wait(CHECK_EVERY_SECS)


def start() -> None:
    global _thread
    if _thread is None or not _thread.is_alive():
        _stop.clear()
        _thread = threading.Thread(target=_run, daemon=True, name="log-integrity")
        _thread.start()


def stop() -> None:
    global _thread
    _stop.set()
    if _thread is not None:
        _thread.join(timeout=3)
        _thread = None
