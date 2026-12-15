"""
FileGuardian – Process Attribution Engine
Resolves PID → process name, exe path, cmdline, username, UID, PPID, and parent name from the REAL OS.

On Linux:  reads /proc/<pid>/ directly (most reliable, zero root requirements for own processes).
           Falls back to psutil.
On Windows: uses psutil (which wraps Win32 APIs).

NEVER fabricates data. Clearly reports attribution_source and attribution_confidence.
If an event cannot be attributed to an active process (e.g. fast ephemeral touch/rm),
it is transparently marked UNVERIFIED / unattributed.
"""
import os
import time
import logging
import platform
import threading
from collections import deque
from typing import Optional, Dict, Any

import psutil

logger = logging.getLogger(__name__)
IS_LINUX = platform.system() == "Linux"


# ─── Linux /proc reader ───────────────────────────────────────────────────────

def _proc_read(pid: int, fname: str) -> Optional[str]:
    """Read a file from /proc/<pid>/ safely. Returns None on any error."""
    try:
        with open(f"/proc/{pid}/{fname}", "rb") as fh:
            return fh.read().decode("utf-8", errors="replace")
    except (FileNotFoundError, PermissionError, ProcessLookupError, OSError):
        return None


def read_proc(pid: int, source: str, confidence: str) -> Dict[str, Any]:
    """What /proc knows about a process. Fast: the process may be about to exit."""
    info = {
        "pid": pid,
        "process_name": "unknown",
        "exe": None,
        "cmdline": None,
        "username": "unknown",
        "uid": -1,
        "ppid": None,
        "parent_name": None,
        "attribution_source": source,
        "attribution_confidence": confidence,
    }

    # /proc/<pid>/exe – symlink to executable binary
    try:
        exe_link = os.readlink(f"/proc/{pid}/exe")
        if exe_link:
            info["exe"] = exe_link
    except (FileNotFoundError, PermissionError, ProcessLookupError, OSError):
        pass

    # /proc/<pid>/comm – command name (≤15 chars)
    comm = _proc_read(pid, "comm")
    if comm:
        info["process_name"] = comm.strip()

    # /proc/<pid>/cmdline – full argv null-separated
    cmdline_raw = _proc_read(pid, "cmdline")
    if cmdline_raw:
        parts = cmdline_raw.split("\x00")
        cmdline = " ".join(p for p in parts if p)
        info["cmdline"] = cmdline or None

    # /proc/<pid>/status – UID and PPID
    status = _proc_read(pid, "status")
    if status:
        for line in status.splitlines():
            if line.startswith("Uid:"):
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        uid = int(parts[1])
                        info["uid"] = uid
                        import pwd
                        info["username"] = pwd.getpwuid(uid).pw_name
                    except (ValueError, KeyError, ImportError):
                        pass
            elif line.startswith("PPid:"):
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        ppid = int(parts[1])
                        info["ppid"] = ppid
                        # Read parent process name
                        parent_comm = _proc_read(ppid, "comm")
                        if parent_comm:
                            info["parent_name"] = parent_comm.strip()
                    except (ValueError, OSError):
                        pass

    return info


def _linux_get_process_info(pid: int, source: str = "proc_scan", confidence: str = "LOW (/proc scan)") -> Dict[str, Any]:
    """Gather process info via /proc first, psutil as fallback."""
    info = read_proc(pid, source, confidence)

    # psutil supplement for any missing fields
    try:
        p = psutil.Process(pid)
        with p.oneshot():
            if info["process_name"] == "unknown":
                info["process_name"] = p.name()
            if not info["exe"]:
                try:
                    info["exe"] = p.exe()
                except Exception:
                    pass
            if not info["cmdline"]:
                try:
                    info["cmdline"] = " ".join(p.cmdline()) or None
                except Exception:
                    pass
            if info["ppid"] is None:
                try:
                    info["ppid"] = p.ppid()
                    info["parent_name"] = p.parent().name() if p.parent() else None
                except Exception:
                    pass
            if info["uid"] == -1:
                try:
                    uids = p.uids()
                    info["uid"] = uids.real
                    import pwd
                    info["username"] = pwd.getpwuid(uids.real).pw_name
                except Exception:
                    pass
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        pass

    return info


# ─── Windows / generic psutil reader ─────────────────────────────────────────

def _generic_get_process_info(pid: int, source: str = "proc_scan", confidence: str = "LOW (/proc scan)") -> Dict[str, Any]:
    """Use psutil to get process info on Windows/macOS."""
    info = {
        "pid": pid,
        "process_name": "unknown",
        "exe": None,
        "cmdline": None,
        "username": "unknown",
        "uid": -1,
        "ppid": None,
        "parent_name": None,
        "attribution_source": source,
        "attribution_confidence": confidence,
    }
    try:
        p = psutil.Process(pid)
        with p.oneshot():
            info["process_name"] = p.name()
            try:
                info["exe"] = p.exe()
            except Exception:
                pass
            try:
                args = p.cmdline()
                info["cmdline"] = " ".join(args) if args else None
            except Exception:
                pass
            try:
                info["ppid"] = p.ppid()
                parent = p.parent()
                info["parent_name"] = parent.name() if parent else None
            except Exception:
                pass
            try:
                uname = p.username()
                info["username"] = uname
                if IS_LINUX or platform.system() == "Darwin":
                    info["uid"] = p.uids().real
                else:
                    info["uid"] = os.getuid() if hasattr(os, "getuid") else -1
            except Exception:
                pass
    except psutil.NoSuchProcess:
        info["process_name"] = "exited"
    except psutil.AccessDenied:
        info["process_name"] = "access-denied"
    except Exception as exc:
        logger.debug("get_process_info(%d): %s", pid, exc)

    return info


# ─── Public API ───────────────────────────────────────────────────────────────

def get_process_info(pid: int, source: str = "proc_scan", confidence: str = "LOW (/proc scan)") -> Dict[str, Any]:
    """Return verified process info for the given PID."""
    if pid is None or pid <= 0:
        return {
            "pid": None,
            "process_name": "unattributed",
            "exe": None,
            "cmdline": None,
            # No process means no known user. This used to be FileGuardian's own
            # account, which blamed the wrong person for other people's changes.
            "username": "unknown",
            "uid": -1,
            "ppid": None,
            "parent_name": None,
            "attribution_source": "watchdog_unattributed",
            "attribution_confidence": "UNVERIFIED",
        }
    if IS_LINUX:
        return _linux_get_process_info(pid, source=source, confidence=confidence)
    return _generic_get_process_info(pid, source=source, confidence=confidence)


def get_current_process_info() -> Dict[str, Any]:
    """Return info about the calling process."""
    return get_process_info(os.getpid(), source="self", confidence="VERIFIED (self)")


def current_username() -> str:
    """Return the username running this process."""
    try:
        import getpass
        return getpass.getuser()
    except Exception:
        return "unknown"


def current_uid() -> int:
    if hasattr(os, "getuid"):
        return os.getuid()
    return -1


# ─── Event Access Tracker (for repeated-access detection) ────────────────────
# path -> deque of (timestamp, count). Entries older than the window are dropped
# on every access, and a periodic sweep removes paths that were never touched
# again, so memory stays bounded by the number of *recently* active files.

ACCESS_WINDOW_SECS = 60.0
_SWEEP_EVERY       = 1000

_access_lock = threading.Lock()
_access_counts: Dict[str, "deque"] = {}
_access_calls = 0


def _prune(dq, cutoff: float) -> None:
    while dq and dq[0][0] <= cutoff:
        dq.popleft()


def record_access(path: str, count: int = 1) -> int:
    """Record `count` accesses to path and return the access count in the last 60 s."""
    global _access_calls
    if not path:
        return 0
    now = time.time()
    cutoff = now - ACCESS_WINDOW_SECS
    norm_path = os.path.abspath(path)
    with _access_lock:
        dq = _access_counts.get(norm_path)
        if dq is None:
            dq = _access_counts[norm_path] = deque()
        _prune(dq, cutoff)
        dq.append((now, max(1, int(count))))
        total = sum(n for _, n in dq)

        _access_calls += 1
        if _access_calls % _SWEEP_EVERY == 0:
            for key in list(_access_counts):
                _prune(_access_counts[key], cutoff)
                if not _access_counts[key]:
                    del _access_counts[key]
        return total


def tracked_path_count() -> int:
    with _access_lock:
        return len(_access_counts)


def reset_access(path: str = None) -> None:
    """Forget access history for one path (or all paths when path is None)."""
    with _access_lock:
        if path is None:
            _access_counts.clear()
        else:
            _access_counts.pop(os.path.abspath(path), None)
