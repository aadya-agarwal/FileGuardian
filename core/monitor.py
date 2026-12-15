"""
FileGuardian – Filesystem Monitor
Uses watchdog (inotify on Linux) for real filesystem events,
correlated with kernel telemetry when available, /proc file descriptor attribution,
and cryptographic File Integrity Monitoring (FIM).

On Linux with auditd active:
AuditMonitor tails kernel audit records to capture exact PID, PPID, UID, and process comm/exe.
As root, fanotify reports the process of every change (core/kernel_watch.py).
Otherwise: whoever has the file open for writing just after the change (best-effort, non-fabricated).

Pipeline (each stage on its own thread, so slow work never blocks inotify delivery):

    watchdog thread --> bounded queue --> event worker --> correlator (dedup) --> pipeline
    (filter, enqueue)                     (metadata,       (150 ms merge)         (hash + FIM, policy,
                                           attribution)                            DB, incidents, SSE)
"""
import os
import time
import queue
import logging
import platform
import stat
import threading
from collections import deque
from contextlib import contextmanager
from typing import Optional, Callable

from watchdog.observers import Observer
from watchdog.events import (
    FileSystemEventHandler,
    FileCreatedEvent, FileModifiedEvent, FileDeletedEvent,
    FileMovedEvent, DirCreatedEvent, DirDeletedEvent, DirMovedEvent,
    FileAttribEvent, DirAttribEvent,
)

import config
from core import encryption, permission_analyzer, process_attribution, event_correlator, policy_engine, fim, incident_manager
from core.audit_monitor import AuditMonitor
from core.kernel_watch import KernelWatch
from database import db

logger = logging.getLogger(__name__)
IS_LINUX = platform.system() == "Linux"
IS_WINDOWS = platform.system() == "Windows"

# Every Windows read updates the last-access time, which watchdog reports as an attribute
# change (watchdog 6 even reported it as a modification). Reads are not changes: mask them.
if IS_WINDOWS:
    from watchdog.observers import winapi as _winapi
    _WINDOWS_NOTIFY_FILTER = _winapi.WATCHDOG_FILE_NOTIFY_FLAGS & ~_winapi.FILE_NOTIFY_CHANGE_LAST_ACCESS
else:
    _WINDOWS_NOTIFY_FILTER = None

# ─── Global State ─────────────────────────────────────────────────────────────
_observer:        Optional[Observer]      = None
_audit_monitor:   Optional[AuditMonitor]  = None
_kernel_watch                             = KernelWatch()
_watch_dir:       str                     = ""
_event_callbacks: list                    = []   # external listeners (SSE, CLI)
_failed_callbacks: set                    = set()  # listeners whose failure was already reported
_event_lock       = threading.Lock()
_change_listeners: list                   = []   # called on the watchdog thread, see add_change_listener

# Raw events: watchdog thread -> bounded queue -> worker thread.
# If the queue fills up, events are dropped AND counted (never silently lost).
_raw_queue: "queue.Queue" = queue.Queue(maxsize=config.EVENT_QUEUE_SIZE)
_worker: Optional[threading.Thread] = None
_worker_stop = threading.Event()

# Performance counters
_EPS_WINDOW       = 5.0            # seconds used for the events/sec sliding window
_perf_lock        = threading.Lock()
_perf_event_times = deque()        # monotonic timestamps of recently processed events
_perf_events_sec  = 0.0            # last computed value (kept for backwards compatibility)
events_processed  = 0
events_dropped    = 0


# ─── Operation Mapping ────────────────────────────────────────────────────────

def _op_from_event(ev_type: type) -> str:
    mapping = {
        FileCreatedEvent: "CREATE",
        FileModifiedEvent: "MODIFY",
        FileDeletedEvent: "DELETE",
        FileMovedEvent: "RENAME",
        DirCreatedEvent: "CREATE",
        # DirModifiedEvent is deliberately absent: it only means "a child changed",
        # which the child's own event already reports. Recording it duplicated every
        # write and made busy folders trip the repeated-access rule.
        DirDeletedEvent: "DELETE",
        DirMovedEvent: "RENAME",
        # watchdog 7 reports chmod/chown and timestamp-only changes (touch) alike as attribute
        # events. "ATTRIB" never leaves the worker: _track_attributes() turns it into CHMOD
        # when permissions really changed and drops it otherwise.
        FileAttribEvent: "ATTRIB",
        DirAttribEvent: "ATTRIB",
    }
    return mapping.get(ev_type, "UNKNOWN")


# ─── Permission baseline (tells chmod from touch) ─────────────────────────────

_WIN_ATTR_MASK = stat.FILE_ATTRIBUTE_READONLY | stat.FILE_ATTRIBUTE_HIDDEN | stat.FILE_ATTRIBUTE_SYSTEM
_attr_lock = threading.Lock()
_attr_seen: dict = {}            # path -> last _attr_signature()
_attr_seed_thread: Optional[threading.Thread] = None


def _attr_signature(path: str) -> Optional[tuple]:
    """(permission bits, uid, gid, Windows attribute flags, mtime) or None if the path is gone."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid,
            getattr(st, "st_file_attributes", 0) & _WIN_ATTR_MASK, st.st_mtime_ns)


def _attr_change_is_real(prev: Optional[tuple], cur: Optional[tuple]) -> bool:
    """Did an attribute event change permissions/ownership, rather than only timestamps?"""
    if cur is None:
        return False                 # already gone: its DELETE event reports it
    if prev is None:
        return True                  # nothing to compare with: report rather than risk a silent miss
    if prev[:4] != cur[:4]:
        return True                  # mode, owner, group or read-only/hidden/system flag changed
    # Windows ACL changes are invisible to stat() and leave the modification time alone,
    # while timestamp-only changes (touch, os.utime) move it.
    return IS_WINDOWS and prev[4] == cur[4]


def _remember_attrs(path: str, sig: Optional[tuple], overwrite: bool = True) -> None:
    with _attr_lock:
        if sig is None:
            _attr_seen.pop(path, None)
        elif path in _attr_seen:
            if overwrite:
                _attr_seen[path] = sig
        elif len(_attr_seen) < config.ATTR_BASELINE_MAX:
            _attr_seen[path] = sig   # beyond the cap, unknown files fail safe (always reported)


# Permission changes FileGuardian makes itself (locking a folder) are not somebody else's doing.
_OWN_CHANGE_LAG = 2.0            # seconds the OS may take to report them
_own_changes: list = []          # [folder, start, end or None while running, {path: permissions set}]


@contextmanager
def own_permission_changes(folder: str):
    """Permission changes made inside this block raise no alert. Yields a dict to fill with
    {path: permissions} before each change, so a different change at the same time still does."""
    entry = [os.path.normcase(folder), time.time(), None, {}]
    with _attr_lock:
        now = time.time()
        _own_changes[:] = [e for e in _own_changes if e[2] is None or e[2] > now - 60] + [entry]
    try:
        yield entry[3]
    finally:
        entry[2] = time.time()


def _is_own_change(path: str, prev: Optional[tuple], cur: Optional[tuple], detected_at: float) -> bool:
    if cur is None or (prev and prev[1:4] != cur[1:4]):
        return False                 # an owner or a read-only/hidden/system flag changed: not ours
    with _attr_lock:
        active = list(_own_changes)
    key = os.path.normcase(path)
    for folder, start, end, modes in active:
        if start <= detected_at <= (end or detected_at) + _OWN_CHANGE_LAG \
                and (key == folder or key.startswith(folder + os.sep)):
            # Windows: what we change (the access list) is invisible to stat()
            if IS_WINDOWS or modes.get(path) == cur[0]:
                return True
    return False


def _track_attributes(path: str, op: str, detected_at: float = 0.0) -> Optional[str]:
    """Keep the permission baseline current. Returns the operation to record, or None to drop it."""
    if op == "DELETE":
        _remember_attrs(path, None)
        return op
    cur = _attr_signature(path)
    with _attr_lock:
        prev = _attr_seen.get(path)
    _remember_attrs(path, cur)
    if op != "ATTRIB":
        return op
    if not _attr_change_is_real(prev, cur) or _is_own_change(path, prev, cur, detected_at):
        return None
    return "CHMOD"


def _seed_attr_baseline(root: str, recursive: bool) -> None:
    """Remember the permissions of files already in the folder (bounded), so a later
    touch on one of them is not mistaken for a permission change."""
    _remember_attrs(root, _attr_signature(root), overwrite=False)
    stack, seen = [root], 0
    while stack and seen < config.ATTR_BASELINE_MAX:
        try:
            entries = list(os.scandir(stack.pop()))
        except OSError:
            continue
        for entry in entries:
            if _is_internal_path(entry.path) or entry.name.startswith(PROBE_PREFIX):
                continue
            # never overwrite: an event the worker already handled saw a fresher state
            _remember_attrs(entry.path, _attr_signature(entry.path), overwrite=False)
            seen += 1
            try:
                if recursive and entry.is_dir(follow_symlinks=False):
                    stack.append(entry.path)
            except OSError:
                pass


def _start_attr_baseline(root: str) -> None:
    global _attr_seed_thread
    with _attr_lock:
        _attr_seen.clear()
    _attr_seed_thread = threading.Thread(target=_seed_attr_baseline, args=(root, config.WATCH_RECURSIVE),
                                         daemon=True, name="attr-baseline")
    _attr_seed_thread.start()


def _is_internal_path(abs_path: str) -> bool:
    """
    FileGuardian's own data and log folders must never generate events: recording an event
    writes to them, which would be the next event, forever. Everything else is watched,
    including other programs' databases and logs.
    """
    own_dirs = [os.path.normcase(os.path.abspath(d)) for d in (config.DATA_DIR, config.LOG_DIR)]

    def inside(path: str) -> bool:
        return any(path == d or path.startswith(d + os.sep) for d in own_dirs)

    path = os.path.normcase(abs_path)
    if inside(path):
        return True
    # The watched folder may reach ours through a link. Resolving every path would be slow,
    # so only names that could be our database or log are resolved.
    own_names = tuple(os.path.normcase(os.path.basename(p)) for p in (config.DB_PATH, config.LOG_FILE))
    if os.path.basename(path).startswith(own_names):
        own_dirs = [os.path.normcase(os.path.realpath(d)) for d in own_dirs]
        return inside(os.path.normcase(os.path.realpath(abs_path)))
    return False


# ─── Files that leave their path ──────────────────────────────────────────────

# Internal operation, never recorded: the old name of a rename. The worker decides whether
# losing that name matters; for ordinary files only the new name is recorded.
_MOVED_AWAY = "MOVED_AWAY"


def _was_seen(path: str) -> bool:
    with _attr_lock:
        return path in _attr_seen


def _departures(path: str, moved_to: Optional[str]) -> list:
    """
    (path, new path or None) for every watched file that disappeared because `path` was
    renamed to `moved_to`, or (moved_to=None) because the folder `path` was removed.
    Renaming or moving out a folder produces one OS event for the folder and none (or only
    synthetic ones) for the files inside, so those are looked up here.
    """
    if moved_to and os.path.normcase(path) == os.path.normcase(moved_to):
        _remember_attrs(path, None)
        return []                       # Windows: only upper and lower case changed, it is the same file
    gone = []
    baselined = set(db.get_fim_paths_at_or_under(path))
    if any(os.path.normcase(p) == os.path.normcase(path) for p in baselined):
        baselined.add(path)
    if moved_to and (policy_engine.leaves_protection(path, moved_to)
                     or policy_engine.loses_sensitive_extension(path, moved_to)
                     or path in baselined):
        gone.append((path, moved_to))
    for child in sorted({*policy_engine.protected_entries_under(path), *baselined} - {path}):
        new_child = moved_to + child[len(path):] if moved_to else None
        # Only files that existed: the lists may name files that were never created, and a
        # deleted file has already been reported (which also removed it from _attr_seen).
        if _was_seen(child) or (new_child and os.path.lexists(new_child)):
            gone.append((child, new_child))
    for gone_path, _ in gone:
        _remember_attrs(gone_path, None)
    if moved_to:
        _remember_attrs(path, None)
    return gone


# ─── Watchdog Handler ─────────────────────────────────────────────────────────

class _FileGuardianHandler(FileSystemEventHandler):
    """Runs on the watchdog thread: filter and enqueue only, never block."""

    def on_any_event(self, watchdog_ev):
        if watchdog_ev.is_synthetic:
            return
        op = _op_from_event(type(watchdog_ev))
        if op == "UNKNOWN":
            return   # opened/closed notifications carry no change
        path = getattr(watchdog_ev, "dest_path", None) or watchdog_ev.src_path
        abs_path = os.path.abspath(path)
        if op == "RENAME" and watchdog_ev.src_path:
            # Before the filters below: renaming a file to a name FileGuardian ignores
            # (a probe name, our own data folder) must not hide that the original is gone.
            old_path = os.path.abspath(watchdog_ev.src_path)
            _note_change(old_path, abs_path)
            if old_path != abs_path and not _is_internal_path(old_path):
                self._enqueue(old_path, _MOVED_AWAY, abs_path)
        if os.path.basename(abs_path).startswith(PROBE_PREFIX):
            _note_probe(abs_path)          # readiness handshake: never recorded as an event
            return
        if _is_internal_path(abs_path):
            return
        if op not in ("RENAME", "ATTRIB"):
            _note_change(abs_path)
        self._enqueue(abs_path, op)

    @staticmethod
    def _enqueue(abs_path: str, op: str, moved_to: Optional[str] = None):
        global events_dropped
        try:
            _raw_queue.put_nowait((time.time(), abs_path, op, moved_to))
        except queue.Full:
            events_dropped += 1
            if events_dropped % 1000 == 1:
                logger.warning("Event queue full: %d events dropped so far", events_dropped)


# ─── Stage 1: build + attribute (worker thread) ───────────────────────────────

def _build_event(detected_at: float, abs_path: str, op: str, moved_to: Optional[str] = None) -> dict:
    """Base event, OS metadata and best-effort process attribution."""
    ev = {
        "timestamp":    detected_at,
        "file_path":    abs_path,
        "operation":    op,
        "pid":          None,
        "process_name": "unattributed",
        "exe":          None,
        "cmdline":      None,
        "username":     "unknown",      # only a known process can tell us the user
        "uid":          -1,
        "ppid":         None,
        "parent_name":  None,
        "attribution_source":     "watchdog_unattributed",
        "attribution_confidence": "UNVERIFIED",
        "owner":        None,
        "grp":          None,
        "permissions":  None,
        "perm_octal":   None,
        "file_size":    None,
        "file_type":    None,
        "status":       "NORMAL",
        "severity":     "LOW",
        "reason":       None,
        "rule_id":      None,
        "source":       "watchdog",
        "latency_ms":   None,
        "sha256":       None,
        "prev_sha256":  None,
        "ack_status":   "UNACKNOWLEDGED",
    }
    if moved_to:
        ev["moved_to"] = moved_to           # file_path is the old name; the rules need both

    if op != "DELETE":
        meta = permission_analyzer.analyze_file(abs_path)
        if meta:
            ev.update({
                "owner":       meta["owner"],
                "grp":         meta["group"],
                "permissions": meta["permissions"],
                "perm_octal":  meta["perm_octal"],
                "file_size":   meta["file_size"],
                "file_type":   meta["file_type"],
            })

    # Attribute as early as possible: the writing process may exit at any moment.
    _try_attribute_process(ev)
    return ev


def _handle_raw_event(detected_at: float, abs_path: str, op: str, moved_to: Optional[str]) -> None:
    if op in (_MOVED_AWAY, "DELETE"):
        for path, new_path in _departures(abs_path, moved_to):
            event_correlator.submit(
                _build_event(detected_at, path, "RENAME" if new_path else "DELETE", new_path), _on_correlated_event)
        if op == _MOVED_AWAY:
            return                       # the new name has its own RENAME event
    op = _track_attributes(abs_path, op, detected_at)
    if op:                               # None: a timestamp-only attribute change
        event_correlator.submit(_build_event(detected_at, abs_path, op), _on_correlated_event)


def _worker_loop():
    while not _worker_stop.is_set():
        try:
            item = _raw_queue.get(timeout=0.2)
        except queue.Empty:
            continue
        try:
            _handle_raw_event(*item)
        except Exception as exc:
            logger.error("Event pipeline error for %s: %s", item[1], exc)
        finally:
            _raw_queue.task_done()


def _ensure_worker():
    global _worker
    if _worker_stop.is_set() and _worker is not None:
        _worker.join(timeout=1.0)   # let a stopping worker finish exiting first
    _worker_stop.clear()
    if _worker is not None and _worker.is_alive():
        return
    _worker = threading.Thread(target=_worker_loop, daemon=True, name="event-worker")
    _worker.start()


# Windows takes 35 to 100 ms to answer who uses a file. In a burst, recording every change matters more.
_LOOKUP_BACKLOG = 5

_PROCESS_FIELDS = ("pid", "process_name", "exe", "cmdline", "username", "uid", "ppid", "parent_name",
                   "attribution_source", "attribution_confidence")


def _try_attribute_process(ev: dict):
    """
    Best effort, straight away: who has the file open for writing right now? When the kernel
    reports the process itself, _ask_kernel() replaces this answer later.
    """
    pid = None
    if not _kernel_watch.running and os.path.isfile(ev["file_path"]):
        if IS_LINUX:
            pid = _linux_find_pid_for_file(ev["file_path"])
        elif IS_WINDOWS and ev["operation"] in ("CREATE", "MODIFY") and _raw_queue.qsize() < _LOOKUP_BACKLOG:
            pid = _windows_find_pid_for_file(ev["file_path"])
    if pid:
        source = "proc_fd" if IS_LINUX else "open_handle"
        info = process_attribution.get_process_info(pid, source=source, confidence="MEDIUM (has the file open for writing)")
    else:
        info = process_attribution.get_process_info(None)
    ev.update({k: info.get(k) for k in _PROCESS_FIELDS})


def _ask_kernel(ev: dict) -> None:
    """The kernel's own record of who made this change (Linux as root, see core/kernel_watch.py)."""
    if not _kernel_watch.running or ev.get("attribution_source") == "kernel_auditd":
        return
    at = ev.get("timestamp", time.time())
    info = _kernel_watch.find(ev["file_path"], ev.get("operation", ""), at)
    if info is None and ev.get("moved_to"):
        # A folder above it was renamed: the kernel reports that folder, not the files inside
        old, new = ev["file_path"], ev["moved_to"]
        while info is None and os.path.basename(old) == os.path.basename(new) and len(old) > len(_watch_dir):
            old, new = os.path.dirname(old), os.path.dirname(new)
            info = _kernel_watch.find(old, "RENAME", at)
    if info is None and ev.get("operation") == "DELETE":
        # `rm -r`: by the time the kernel's message is read, the folder that held the file may be
        # gone, and its name with it. Whoever removed the folder had to empty it first, so it is
        # the likely one, but the kernel did not say so for this file.
        parent = os.path.dirname(ev["file_path"])
        while info is None and len(parent) > len(_watch_dir):
            info = _kernel_watch.find(parent, "DELETE", at)
            parent = os.path.dirname(parent)
        if info:
            info["attribution_confidence"] = "HIGH (deleted the folder it was in)"
    if info:
        ev.update({k: info.get(k) for k in _PROCESS_FIELDS})


def _linux_find_pid_for_file(path: str) -> Optional[int]:
    """The process that has the file open for writing. Programs that only read it did not change it."""
    own_pid = os.getpid()
    try:
        for pid_dir in os.listdir("/proc"):
            if not pid_dir.isdigit() or int(pid_dir) == own_pid:
                continue
            fd_dir = f"/proc/{pid_dir}/fd"
            try:
                for fd in os.listdir(fd_dir):
                    try:
                        if os.readlink(f"{fd_dir}/{fd}") == path and _opened_for_writing(pid_dir, fd):
                            return int(pid_dir)
                    except (OSError, ValueError):
                        continue
            except (PermissionError, FileNotFoundError, ProcessLookupError):
                continue
    except Exception:
        pass
    return None


def _opened_for_writing(pid: str, fd: str) -> bool:
    with open(f"/proc/{pid}/fdinfo/{fd}") as fh:
        for line in fh:
            if line.startswith("flags:"):
                return int(line.split()[1], 8) & os.O_ACCMODE != os.O_RDONLY
    return False


def _windows_find_pid_for_file(path: str) -> Optional[int]:
    from core import win_writers
    return win_writers.writer_of(path)


# ─── Auditd Callback ──────────────────────────────────────────────────────────

def _on_audit_event(audit_ev: dict):
    """Called by AuditMonitor when a Linux kernel audit event occurs."""
    audit_ev["attribution_source"] = "kernel_auditd"
    audit_ev["attribution_confidence"] = "VERIFIED (auditd)"
    event_correlator.submit(audit_ev, _on_correlated_event)


# ─── Stage 2: integrity enrichment (after dedup) ──────────────────────────────

def _enrich_integrity(ev: dict) -> None:
    """
    SHA-256 + FIM baseline comparison. Runs once per merged event instead of once
    per raw inotify event, and skips hashing very large files on every change
    (a full FIM scan still covers them).
    """
    abs_path = ev["file_path"]
    op = ev.get("operation")
    # Busy files are skipped: hashing a growing log on every line is wasted work, and on
    # Windows an open handle can get in the way of the program that owns the file.
    if op != "DELETE" and not policy_engine.is_busy_file(abs_path) and os.path.isfile(abs_path):
        if (ev.get("file_size") or 0) <= config.HASH_MAX_BYTES:
            ev["sha256"] = fim.calculate_sha256(abs_path)
        if op in ("CREATE", "MODIFY", "RENAME") and not ev.get("moved_to"):
            ev["looks_encrypted"] = encryption.looks_encrypted(abs_path)

    fim_anomaly = fim.check_file_against_baseline(abs_path, operation=op)
    if fim_anomaly and fim_anomaly.get("status") in ("HASH_MISMATCH", "FILE_DELETED", "METADATA_DRIFT"):
        ev["fim_anomaly"] = fim_anomaly["status"]
        ev["prev_sha256"] = fim_anomaly.get("previous_hash")
        if fim_anomaly.get("current_hash"):
            ev["sha256"] = fim_anomaly["current_hash"]
        ev["fim_reason"] = fim_anomaly.get("reason")


# ─── Event Pipeline ───────────────────────────────────────────────────────────

def _on_correlated_event(ev: dict):
    """Called after dedup window: integrity check, policy, save, incidents, broadcast."""
    if ev.get("file_path"):
        _ask_kernel(ev)

    if str(ev.get("source", "")).startswith("watchdog") and ev.get("file_path"):
        try:
            _enrich_integrity(ev)
        except Exception as exc:
            logger.warning("Integrity check failed for %s: %s", ev.get("file_path"), exc)

    # Policy evaluation
    policy_engine.evaluate_event(ev)

    # Detection latency: OS event -> evaluated (includes the dedup window)
    ev["latency_ms"] = round((time.time() - ev.get("timestamp", time.time())) * 1000, 2)
    _publish(ev)


def record_own_action(path: str, operation: str, reason: str, rule_id: str,
                      severity: str = "LOW", username: str = "unknown") -> dict:
    """Record something FileGuardian did itself. Above LOW it is an alert and joins an incident."""
    ev = {
        "timestamp": time.time(), "file_path": path, "operation": operation, "reason": reason,
        "rule_id": rule_id, "severity": severity, "status": "NORMAL" if severity == "LOW" else "SUSPICIOUS",
        "username": username, "source": "fileguardian", "process_name": "unattributed",
        "attribution_source": "fileguardian", "attribution_confidence": "VERIFIED (FileGuardian's own action)",
    }
    _publish(ev)
    return ev


def _publish(ev: dict):
    """Save an evaluated event, group it into an incident and broadcast it."""
    global _perf_events_sec, events_processed

    row_id = db.insert_event(ev)
    ev["id"] = row_id

    # Automatic Security Incident Grouping
    if ev.get("status") == "SUSPICIOUS":
        try:
            inc_id = incident_manager.process_event_for_incidents(ev)
            if inc_id:
                ev["incident_id"] = inc_id
        except Exception as exc:
            logger.debug("Incident grouping error: %s", exc)

    with _perf_lock:
        events_processed += 1
        _perf_event_times.append(time.monotonic())
    _perf_events_sec = events_per_second()

    # Broadcast to listeners (SSE, CLI)
    with _event_lock:
        callbacks = list(_event_callbacks)
    for cb in callbacks:
        try:
            cb(ev)
        except Exception:
            # A failing listener must not break the pipeline, but it must not fail
            # silently either: full traceback once per listener, then debug level.
            name = getattr(cb, "__qualname__", repr(cb))
            if name not in _failed_callbacks:
                _failed_callbacks.add(name)
                logger.warning("Event listener %s failed (further failures logged at DEBUG)", name, exc_info=True)
            else:
                logger.debug("Event listener %s failed again", name, exc_info=True)

    suspicious = ev.get("status") == "SUSPICIOUS"
    logger.log(
        logging.WARNING if suspicious else logging.INFO,
        "[%s] %s %s pid=%s user=%s perm=%s",
        ev.get("status", "NORMAL"), ev.get("operation", "?"), ev.get("file_path", "?"),
        ev.get("pid"), ev.get("username"), ev.get("permissions")
    )


def add_change_listener(listener: Callable[..., None]):
    """
    listener(*paths) is called for every change to a file (two paths for a rename), straight from
    the watchdog thread: long before the event is hashed and stored, even when a burst has filled
    the queue. It must return at once.
    """
    if listener not in _change_listeners:
        _change_listeners.append(listener)


def remove_change_listener(listener: Callable[..., None]):
    if listener in _change_listeners:
        _change_listeners.remove(listener)


def _note_change(*paths: str) -> None:
    for listener in list(_change_listeners):
        try:
            listener(*paths)
        except Exception:
            logger.exception("Change listener failed")     # must never stop the watchdog thread


def add_event_callback(cb: Callable[[dict], None]):
    with _event_lock:
        _event_callbacks.append(cb)


def remove_event_callback(cb: Callable[[dict], None]):
    with _event_lock:
        try:
            _event_callbacks.remove(cb)
        except ValueError:
            pass


# ─── Start / Stop ─────────────────────────────────────────────────────────────

# ─── Watch readiness ──────────────────────────────────────────────────────────
# Observer.start()/schedule() return before the watchdog thread has registered the
# watch with the OS. On slow machines that took well over 300 ms, and changes made
# in that window were silently lost. start_monitoring() therefore writes a hidden
# probe file into the folder and waits until the handler actually sees it.

PROBE_PREFIX = ".fileguardian-probe-"
_probe_lock = threading.Lock()
_probe_waiters: dict = {}            # probe path -> threading.Event


def _note_probe(path: str) -> None:
    with _probe_lock:
        waiter = _probe_waiters.get(path)
    if waiter:
        waiter.set()


def _wait_until_watching(directory: str, timeout: float) -> bool:
    """True once the watch on `directory` is confirmed live; False if it could not be confirmed."""
    probe = os.path.join(directory, f"{PROBE_PREFIX}{os.getpid()}-{time.monotonic_ns()}")
    seen = threading.Event()
    with _probe_lock:
        _probe_waiters[probe] = seen
    started = time.monotonic()
    try:
        while time.monotonic() - started < timeout:
            try:
                with open(probe, "w") as fh:          # each write is a fresh change to notice
                    fh.write("fileguardian readiness probe")
            except OSError as exc:
                # e.g. a read-only mount: cannot confirm, so give the watcher a moment instead
                logger.info("Cannot write a readiness probe in %s (%s); waiting briefly instead", directory, exc)
                time.sleep(0.5)
                return False
            if seen.wait(0.1):
                logger.debug("Watch on %s live after %.0f ms", directory, (time.monotonic() - started) * 1000)
                return True
        logger.warning("Watch on %s not confirmed within %.1f s; the first changes may be missed", directory, timeout)
        return False
    finally:
        with _probe_lock:
            _probe_waiters.pop(probe, None)
        try:
            os.remove(probe)
        except OSError:
            pass


def _new_observer():
    """
    A watchdog Observer tuned for prompt, complete delivery.

    - timeout: watchdog 7 on Windows collects OS events for `timeout` seconds before
      delivering them (default 1 s). 0.1 s keeps detection well under a second.
    - notify_filter (Windows): see _WINDOWS_NOTIFY_FILTER.
    - plain event queue: watchdog's own queue drops an event identical to the one queued
      just before it. With batched delivery, N quick writes to one file arrive together and
      collapsed to one, undercounting REPEATED_ACCESS. The correlator already merges
      duplicates and sums their access_count, so every raw event is kept here.
    """
    kwargs = {"timeout": config.WATCH_EVENT_LATENCY}
    if _WINDOWS_NOTIFY_FILTER is not None:
        kwargs["notify_filter"] = _WINDOWS_NOTIFY_FILTER
    observer = Observer(**kwargs)
    if isinstance(getattr(observer, "_event_queue", None), queue.Queue):
        observer._event_queue = queue.Queue()   # must happen before schedule() creates emitters
    else:
        logger.warning("watchdog internals changed: repeated events in one batch may be merged")
    return observer


def start_monitoring(watch_dir: str = None, wait_ready: bool = True, ready_timeout: float = 5.0) -> bool:
    """
    Start (or retarget) the watchdog and auditd monitors on watch_dir.
    Returns True once the watch is confirmed live (see _wait_until_watching),
    False if that could not be confirmed (e.g. read-only folder).
    """
    global _observer, _audit_monitor, _watch_dir
    new_dir = os.path.abspath(os.path.expanduser(watch_dir or config.DEFAULT_WATCH_DIR))
    if not IS_WINDOWS and os.path.islink(new_dir):
        # inotify would watch the link itself, where nothing ever happens, and report no changes at all
        new_dir = os.path.realpath(new_dir)
        logger.info("The folder is a link; watching %s", new_dir)

    os.makedirs(new_dir, exist_ok=True)
    db.add_monitored_path(new_dir)
    policy_engine.refresh_rules_from_db()
    _ensure_worker()

    changed = True
    if _observer and _observer.is_alive():
        if new_dir != _watch_dir:
            # Previously only the name changed while the observer kept watching the
            # old directory. Re-schedule the watch on the live observer instead.
            _observer.unschedule_all()
            _start_attr_baseline(new_dir)
            _observer.schedule(_FileGuardianHandler(), new_dir, recursive=config.WATCH_RECURSIVE)
            logger.info("FileGuardian watch moved %s -> %s", _watch_dir, new_dir)
        else:
            changed = False              # already watching this folder
    else:
        _observer = _new_observer()
        _start_attr_baseline(new_dir)
        _observer.schedule(_FileGuardianHandler(), new_dir, recursive=config.WATCH_RECURSIVE)
        _observer.start()
        logger.info("FileGuardian watchdog started -> %s", new_dir)
    _watch_dir = new_dir
    if IS_LINUX and (changed or not _kernel_watch.running):
        _kernel_watch.start(new_dir)

    if IS_LINUX and (not _audit_monitor or not _audit_monitor.running):
        _audit_monitor = AuditMonitor()
        _audit_monitor.start(_on_audit_event)

    if not wait_ready or not changed:
        return True
    return _wait_until_watching(new_dir, ready_timeout)


def drain(timeout: float = 5.0) -> bool:
    """Wait until queued raw events are processed and emitted. True if fully drained."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _raw_queue.unfinished_tasks == 0 and event_correlator.pending_count() == 0:
            return True
        time.sleep(0.02)
    return False


def stop_monitoring():
    global _observer, _audit_monitor
    if _audit_monitor:
        _audit_monitor.stop()
        _audit_monitor = None

    if _observer and _observer.is_alive():
        _observer.stop()
        _observer.join(timeout=5)
        drain(timeout=3.0)          # finish what was already captured
        event_correlator.flush_all()
        logger.info("FileGuardian monitoring stopped.")
    _kernel_watch.stop()
    _observer = None
    _worker_stop.set()


def is_running() -> bool:
    return bool(_observer and _observer.is_alive())


def get_watch_dir() -> str:
    return _watch_dir


def events_per_second() -> float:
    """Events processed per second over the last few seconds (decays to 0 when idle)."""
    now = time.monotonic()
    with _perf_lock:
        while _perf_event_times and _perf_event_times[0] < now - _EPS_WINDOW:
            _perf_event_times.popleft()
        return round(len(_perf_event_times) / _EPS_WINDOW, 2)


def get_perf_stats() -> dict:
    import psutil
    proc = psutil.Process(os.getpid())
    return {
        "cpu_pct":        psutil.cpu_percent(interval=None),
        "mem_mb":         round(proc.memory_info().rss / 1_048_576, 2),
        "events_sec":     events_per_second(),
        "events_total":   events_processed,
        "events_dropped": events_dropped,
        "queue_depth":    _raw_queue.qsize(),
        "watch_dir":      _watch_dir,
    }
