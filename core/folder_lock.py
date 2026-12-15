"""
FileGuardian – folder lock: a folder becomes read-only when too much changes in it at once.

Meant for what ransomware and bulk tampering look like: many changes in a short time. Set up
per folder by an administrator, starting in "dry run", which only reports what it would have
locked. Once locked, the folder stays read-only until an administrator enters their password
(or until the optional automatic unlock). Reading a file is not a change, and FileGuardian
does not see it, so it never locks a folder.

    watchdog thread --> note_change(): counts --> limit reached --> "folder-lock" thread: locks

Counting happens on the watchdog thread because the event pipeline can be seconds behind
during exactly the kind of burst this is for. Only the dashboard (app.py) runs this; the
terminal monitor just watches.
"""
import json
import logging
import os
import queue
import threading
import time
from collections import OrderedDict, deque
from typing import Dict, List, Optional

import config
from core import monitor, policy_engine, readonly
from core.readonly import LockError
from database import db

logger = logging.getLogger(__name__)

RULE_ID = "FOLDER_LOCK"
MODES = ("dry_run", "on")
WINDOW_SECS = 60.0
SAME_CHANGE_SECS = 1.0           # the OS reports one save as several changes, on a busy computer not at once
MIN_THRESHOLD, MAX_THRESHOLD, DEFAULT_THRESHOLD = 5, 100_000, 50
MAX_AUTO_UNLOCK = 7 * 24 * 60    # minutes
QUIET_SECS = 300.0               # between two reports of a dry run, or of a lock that failed


class UnknownFolder(Exception):
    """No rule with this id."""


class _Counter:
    """Recent changes in one folder. Used by the watchdog thread only, apart from `paused_until`."""

    def __init__(self, rule: dict):
        self.rule_id = rule["id"]
        self.prefix = os.path.normcase(rule["folder"])
        self.threshold = rule["threshold"]
        self.times: deque = deque(maxlen=self.threshold)
        self.recent: OrderedDict = OrderedDict()      # path -> time of the last change counted
        self.paused_until = float("inf") if rule["locked_at"] else 0.0

    def covers(self, path: str) -> bool:
        return path == self.prefix or path.startswith(self.prefix + os.sep)

    def add(self, path: str, now: float) -> Optional[float]:
        """Count one change. Returns how many seconds the changes took once the limit is reached."""
        while self.recent and next(iter(self.recent.values())) < now - SAME_CHANGE_SECS:
            self.recent.popitem(last=False)
        if path in self.recent:
            return None
        self.recent[path] = now
        self.times.append(now)
        took = now - self.times[0]
        if len(self.times) < self.threshold or took > WINDOW_SECS:
            return None
        self.times.clear()
        return took


_state_lock = threading.RLock()            # one lock, unlock or change of a rule at a time
_counters: Dict[int, _Counter] = {}        # replaced as a whole, never changed in place
_jobs: "queue.Queue" = queue.Queue()
_worker: Optional[threading.Thread] = None
_stop = threading.Event()


# ─── Counting (watchdog thread) ───────────────────────────────────────────────

def note_change(*paths: str) -> None:
    """A file changed; a rename brings its old and its new name and counts once per folder."""
    counters = _counters
    if not counters:
        return
    # Logs and databases change constantly by design
    names = [os.path.normcase(p) for p in paths if not policy_engine.is_busy_file(p)]
    now = time.monotonic()
    for counter in counters.values():
        path = next((p for p in names if counter.covers(p)), None)
        if path is None or now < counter.paused_until:
            continue
        took = counter.add(path, now)
        if took is not None:
            counter.paused_until = float("inf")       # until the folder-lock thread has decided
            _jobs.put((counter.rule_id, f"{counter.threshold} changes in {max(took, 0.1):.1f} s"))


def _on_event(ev: dict) -> None:
    """Files that look encrypted lock the folder at once, however few changes there were."""
    if not ev.get("mass_encryption"):
        return
    path, now = os.path.normcase(ev["file_path"]), time.monotonic()
    for counter in _counters.values():
        if counter.covers(path) and now >= counter.paused_until:
            counter.paused_until = float("inf")
            _jobs.put((counter.rule_id, f"{ev['mass_encryption']} files that look encrypted"))


# ─── Folder-lock thread ───────────────────────────────────────────────────────

def _run() -> None:
    while not _stop.is_set():
        try:
            rule_id, what = _jobs.get(timeout=1.0)
        except queue.Empty:
            rule_id = None
        try:
            if rule_id is not None:
                _limit_reached(rule_id, what)
            _unlock_expired()
        except Exception:
            logger.exception("Folder lock failed")


def _limit_reached(rule_id: int, what: str) -> None:
    with _state_lock:
        rule = db.get_folder_lock(rule_id)
        if rule is None or rule["locked_at"]:
            return
        folder = rule["folder"]
        if rule["mode"] == "on":
            try:
                _lock(rule, f"Folder locked after {what}", "unknown")
                return
            except LockError as exc:
                logger.error("Could not lock %s: %s", folder, exc)
                monitor.record_own_action(folder, "LOCK", f"{what}, but the folder could NOT be locked: {exc}",
                                          RULE_ID, "CRITICAL")
        else:
            db.update_folder_lock(rule_id, dry_run_hits=rule["dry_run_hits"] + 1, last_hit_at=time.time())
            monitor.record_own_action(folder, "LOCK", f"Dry run: would have locked this folder after {what}",
                                      RULE_ID, "HIGH")
        counter = _counters.get(rule_id)
        if counter:
            counter.paused_until = time.monotonic() + QUIET_SECS


def _unlock_expired() -> None:
    if not _counters:
        return
    with _state_lock:
        for rule in db.get_folder_locks():
            if rule["locked_at"] and rule["unlock_at"] and rule["unlock_at"] <= time.time():
                try:
                    _unlock(rule, "unknown", f"unlocked automatically after {rule['auto_unlock_minutes']} min")
                except LockError as exc:
                    logger.warning("Automatic unlock of %s failed, trying again in a minute: %s", rule["folder"], exc)
                    db.update_folder_lock(rule["id"], unlock_at=time.time() + 60)


# ─── Locking and unlocking (callers hold _state_lock) ─────────────────────────

def _lock(rule: dict, reason: str, user: str) -> List[str]:
    now = time.time()
    unlock_at = now + rule["auto_unlock_minutes"] * 60 if rule["auto_unlock_minutes"] else None

    identity = _identity(rule["folder"])

    def save(restore: dict) -> None:
        # Marked as locked from the first change on: after a crash half-way, the dashboard
        # shows the folder as locked and unlocking it undoes whatever had been done.
        db.update_folder_lock(rule["id"], locked_at=now, unlock_at=unlock_at, lock_reason=reason,
                              restore=json.dumps({**restore, "identity": identity}))

    try:
        with monitor.own_permission_changes(rule["folder"]) as expected:
            failed = readonly.lock(rule["folder"], save, expected)
    except LockError:
        _clear(rule["id"])
        raise
    except OSError as exc:
        _clear(rule["id"])
        raise LockError(str(exc)) from exc
    _reload(changed=rule["id"])
    if failed:
        reason += f". {len(failed)} items could not be made read-only, such as {failed[0]}"
    logger.warning("%s: %s", reason, rule["folder"])
    monitor.record_own_action(rule["folder"], "LOCK", reason, RULE_ID, "CRITICAL", user)
    return failed


def _identity(folder: str) -> Optional[List[int]]:
    """Tells a folder from another one put in its place."""
    try:
        st = os.stat(folder)
        return [st.st_dev, st.st_ino]
    except OSError:
        return None


def _still_there(rule: dict) -> bool:
    identity = json.loads(rule["restore"] or "{}").get("identity")
    return identity is not None and identity == _identity(rule["folder"])


def _unlock(rule: dict, user: str, how: str) -> List[str]:
    folder = rule["folder"]
    if not _still_there(rule):
        raise LockError("the locked folder is no longer at this path. If it was renamed or moved, put it back "
                        "first; if it is gone for good, remove it from this list")
    with monitor.own_permission_changes(folder) as expected:
        failed = readonly.unlock(folder, json.loads(rule["restore"] or "{}"), expected)
    _clear(rule["id"])
    reason = f"Folder {how}"
    if failed:
        reason += f". {len(failed)} items are still read-only, such as {failed[0]}"
    logger.info("%s: %s", reason, folder)
    monitor.record_own_action(folder, "UNLOCK", reason, RULE_ID, "MEDIUM" if failed else "LOW", user)
    return failed


def _clear(rule_id: int) -> None:
    db.update_folder_lock(rule_id, locked_at=None, unlock_at=None, lock_reason=None, restore=None)
    _reload(changed=rule_id)


def _reload(changed: Optional[int] = None) -> None:
    """Build the counters again. Folders other than `changed` carry on from where they were."""
    global _counters
    fresh = {}
    for rule in db.get_folder_locks():
        old, new = _counters.get(rule["id"]), _Counter(rule)
        keep = old and rule["id"] != changed and not rule["locked_at"]
        fresh[rule["id"]] = old if keep else new
    _counters = fresh


# ─── Which folders may be locked ──────────────────────────────────────────────

_SYSTEM_DIRS = ["/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/run", "/sbin", "/sys", "/usr"] \
    if not config.IS_WINDOWS else \
    [os.environ.get(name, "") for name in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData")]


def _real(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


def _inside(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder.rstrip(os.sep) + os.sep)


def _checked_folder(folder: str) -> str:
    """The folder written the way the monitor reports paths; LockError if it may not be locked."""
    watch_dir = monitor.get_watch_dir()
    if not watch_dir:
        raise LockError("monitoring is not running")
    if not isinstance(folder, str) or not folder.strip():
        raise LockError("enter a folder")
    folder = os.path.join(watch_dir, os.path.expanduser(folder.strip()))      # relative to the watched folder
    if not os.path.isdir(folder):
        raise LockError("that folder does not exist")
    real, real_watch = _real(folder), _real(watch_dir)
    if not _inside(real, real_watch):
        raise LockError("it must be inside the monitored folder, or changes in it would not be seen")
    # Locking one of these could stop the computer, the user's session or FileGuardian itself
    if os.path.dirname(real) == real or _inside(_real(config.HOME_DIR), real):
        raise LockError("a home folder or a whole drive cannot be locked; choose a folder inside it")
    if any(_inside(real, _real(d)) or _inside(_real(d), real) for d in _SYSTEM_DIRS if d):
        raise LockError("system folders cannot be locked")
    for own in (config.DATA_DIR, config.LOG_DIR, config.BASE_DIR):
        if _inside(real, _real(own)) or _inside(_real(own), real):
            raise LockError("FileGuardian's own folders, and folders that contain them, cannot be locked")
    relative = os.path.relpath(os.path.realpath(folder), os.path.realpath(watch_dir))
    return os.path.normpath(os.path.join(watch_dir, relative))


# ─── Rules (called by the API) ────────────────────────────────────────────────

def list_rules() -> List[dict]:
    """Every rule for display; what is needed to undo a lock stays on the server."""
    watch_dir = monitor.get_watch_dir()
    rules = []
    for rule in db.get_folder_locks():
        rule["locked"] = bool(rule["locked_at"])
        rule["missing"] = rule["locked"] and not _still_there(rule)
        rule.pop("restore")
        rule["watched"] = monitor.is_running() and _inside(_real(rule["folder"]), _real(watch_dir))
        rules.append(rule)
    return rules


def locked_count() -> int:
    return sum(1 for rule in db.get_folder_locks() if rule["locked_at"])


def _get(rule_id: int) -> dict:
    rule = db.get_folder_lock(rule_id)
    if rule is None:
        raise UnknownFolder(rule_id)
    return rule


def _settings_text(mode: str, threshold: int, auto_unlock_minutes: int) -> str:
    return f"{mode}, {threshold} changes / {WINDOW_SECS:.0f} s, auto-unlock: " + \
        (f"{auto_unlock_minutes} min" if auto_unlock_minutes else "never")


def add_rule(folder: str, mode: str, threshold: int, auto_unlock_minutes: int, user: str) -> int:
    with _state_lock:
        folder = _checked_folder(folder)
        for other in db.get_folder_locks():
            if _inside(_real(folder), _real(other["folder"])) or _inside(_real(other["folder"]), _real(folder)):
                raise LockError(f"it overlaps with {other['folder']}, which is already in this list")
        rule_id = db.create_folder_lock(folder, mode, threshold, auto_unlock_minutes)
        _reload()
    db.add_policy_audit_log("FOLDER_LOCK_ADD", folder, "", _settings_text(mode, threshold, auto_unlock_minutes), user=user)
    return rule_id


def change_rule(rule_id: int, mode: str, threshold: int, auto_unlock_minutes: int, user: str) -> None:
    with _state_lock:
        rule = _get(rule_id)
        if rule["locked_at"]:
            raise LockError("unlock the folder before changing its settings")
        if mode == "on":
            _checked_folder(rule["folder"])
        db.update_folder_lock(rule_id, mode=mode, threshold=threshold, auto_unlock_minutes=auto_unlock_minutes)
        _reload(changed=rule_id)
    db.add_policy_audit_log("FOLDER_LOCK_CHANGE", rule["folder"],
                            _settings_text(rule["mode"], rule["threshold"], rule["auto_unlock_minutes"]),
                            _settings_text(mode, threshold, auto_unlock_minutes), user=user)


def remove_rule(rule_id: int, user: str) -> None:
    with _state_lock:
        rule = _get(rule_id)
        # A folder that no longer exists can only be forgotten
        if rule["locked_at"] and _still_there(rule):
            raise LockError("unlock the folder before removing it from this list")
        db.delete_folder_lock(rule_id)
        _reload()
    db.add_policy_audit_log("FOLDER_LOCK_REMOVE", rule["folder"], rule["mode"], "", user=user)


def lock_now(rule_id: int, user: str) -> List[str]:
    with _state_lock:
        rule = _get(rule_id)
        if rule["locked_at"]:
            raise LockError("it is already locked")
        _checked_folder(rule["folder"])
        failed = _lock(rule, f"Folder locked by {user}", user)
    db.add_policy_audit_log("FOLDER_LOCK", rule["folder"], "unlocked", "locked", user=user)
    return failed


def unlock(rule_id: int, user: str) -> List[str]:
    """Unlock a folder. The caller has already checked the user's password."""
    with _state_lock:
        rule = _get(rule_id)
        if not rule["locked_at"]:
            raise LockError("it is not locked")
        failed = _unlock(rule, user, f"unlocked by {user}")
    db.add_policy_audit_log("FOLDER_UNLOCK", rule["folder"], "locked", "unlocked", user=user)
    return failed


# ─── Start / stop ─────────────────────────────────────────────────────────────

def start() -> None:
    """Load the rules and begin counting. Locked folders stay locked across a restart."""
    global _worker, _counters
    with _state_lock:
        for rule in db.get_folder_locks():
            if rule["locked_at"]:
                readonly.remember_modes(json.loads(rule["restore"] or "{}"))
                logger.warning("Folder is locked: %s", rule["folder"])
        _counters = {}
        _reload()
    monitor.add_change_listener(note_change)
    monitor.remove_event_callback(_on_event)
    monitor.add_event_callback(_on_event)
    if _worker is None or not _worker.is_alive():
        _stop.clear()
        _worker = threading.Thread(target=_run, daemon=True, name="folder-lock")
        _worker.start()


def stop() -> None:
    """Stop counting. Nothing is unlocked: stopping FileGuardian must not be a way around a lock."""
    global _worker
    monitor.remove_change_listener(note_change)
    monitor.remove_event_callback(_on_event)
    _stop.set()
    if _worker is not None:
        _worker.join(timeout=3)
        _worker = None
