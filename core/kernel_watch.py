"""
FileGuardian – asks the Linux kernel which process made a change (fanotify).

inotify, which the monitor uses, says what changed but not who did it. fanotify reports the
process id with every change, as recorded by the kernel itself at that moment. It needs root
(CAP_SYS_ADMIN) and Linux 5.9; without them this stays off and attribution is best-effort.

Short commands such as `rm` are often gone by the time we look them up in /proc. So the start
of every program is watched too: the kernel queues "process 4711 started /usr/bin/rm" before
anything 4711 does, and that stays true after it has exited.

Only evidence is recorded here: nothing is ever blocked or delayed.
"""
import ctypes
import logging
import os
import select
import struct
import threading
import time
from collections import OrderedDict, deque
from typing import Dict, Optional, Tuple

from core import process_attribution

logger = logging.getLogger(__name__)

# linux/fanotify.h
_INIT_FLAGS = 0x1 | 0x2 | 0x400 | 0x800          # CLOEXEC, NONBLOCK, REPORT_DIR_FID, REPORT_NAME
_MARK_ADD, _MARK_FILESYSTEM = 0x1, 0x100
MODIFY, ATTRIB, MOVED_FROM, MOVED_TO, CREATE, DELETE = 0x2, 0x4, 0x40, 0x80, 0x100, 0x200
_OPEN_EXEC, _OVERFLOW, _ONDIR = 0x1000, 0x4000, 0x40000000
_CHANGES = MODIFY | ATTRIB | MOVED_FROM | MOVED_TO | CREATE | DELETE
_INFO_DFID_NAME = 2
_AT_FDCWD = -100
_O_PATH = getattr(os, "O_PATH", 0o10000000)

_OPERATIONS = {"MODIFY": MODIFY, "WRITE": MODIFY, "CREATE": CREATE | MOVED_TO, "DELETE": DELETE | MOVED_FROM,
               "RENAME": MOVED_FROM | MOVED_TO, "CHMOD": ATTRIB}

SOURCE, CONFIDENCE = "fanotify", "VERIFIED (kernel, fanotify)"
_KEEP_SECS = 10.0                 # how long after a change it can still be looked up
_MAX_PATHS = 20_000
_MAX_PROGRAMS = 5_000


class KernelWatch:
    def __init__(self):
        self._fd = -1
        self._mounts: Dict[int, int] = {}               # file system id -> open directory on it
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._changes: "OrderedDict[str, deque]" = OrderedDict()     # path -> (time, mask, process info)
        self._programs: "OrderedDict[int, dict]" = OrderedDict()     # pid -> info from when it started
        self._live: Dict[int, Tuple[float, dict]] = {}               # pid -> info, for a moment
        self._folders: Dict[bytes, Tuple[float, Optional[str]]] = {}  # kernel handle -> path, for a moment
        self._root = self._real_root = ""

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    # ─── Start / stop ─────────────────────────────────────────────────────────

    def start(self, watch_dir: str) -> bool:
        """True if the kernel will tell us. False without the rights, or on an old kernel."""
        self.stop()
        self._root, self._real_root = watch_dir, os.path.realpath(watch_dir)
        try:
            self._libc = ctypes.CDLL(None, use_errno=True)
            self._libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
            self._fd = self._call(self._libc.fanotify_init, _INIT_FLAGS, os.O_RDONLY)
            for path, mask in ((self._real_root, _CHANGES | _ONDIR), ("/usr", _OPEN_EXEC), ("/", _OPEN_EXEC)):
                try:
                    self._call(self._libc.fanotify_mark, self._fd, _MARK_ADD | _MARK_FILESYSTEM, mask, _AT_FDCWD, path.encode())
                    if os.statvfs(path).f_fsid not in self._mounts:
                        self._mounts[os.statvfs(path).f_fsid] = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
                except OSError:
                    if path == self._real_root:
                        raise
        except (OSError, AttributeError) as exc:
            logger.info("Kernel process attribution is off (%s). It needs root and Linux 5.9", exc)
            self._close()
            return False
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="kernel-watch")
        self._thread.start()
        logger.info("The kernel reports which process makes each change (fanotify)")
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None
        self._close()
        with self._lock:
            self._changes.clear()

    def _close(self) -> None:
        for fd in (self._fd, *self._mounts.values()):
            if fd >= 0:
                os.close(fd)
        self._fd = -1
        self._mounts = {}

    @staticmethod
    def _call(function, *args) -> int:
        result = function(*args)
        if result < 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        return result

    # ─── Lookup ───────────────────────────────────────────────────────────────

    def find(self, path: str, operation: str, at: float) -> Optional[dict]:
        """Who made this change, if the kernel reported it. `at` is when the monitor noticed it."""
        wanted = _OPERATIONS.get(operation, _CHANGES)
        with self._lock:
            matches = [(when, info) for when, mask, info in self._changes.get(path, ())
                       if mask & wanted and at - 2.0 <= when <= at + 1.0]
        return dict(matches[-1][1]) if matches else None          # a copy: callers may adjust it

    # ─── Reading (own thread) ─────────────────────────────────────────────────

    def _run(self) -> None:
        poll = select.poll()
        poll.register(self._fd, select.POLLIN)
        while not self._stop.is_set():
            try:
                if poll.poll(200):
                    self._read(os.read(self._fd, 256 * 1024))
            except BlockingIOError:
                continue
            except Exception:
                logger.exception("Kernel process attribution stopped")
                return

    def _read(self, data: bytes) -> None:
        offset = 0
        while offset + 24 <= len(data):
            length, _, _, header, mask, _, pid = struct.unpack_from("=IBBHQii", data, offset)
            if length < 24:
                return
            if not mask & _OVERFLOW:
                try:
                    path = self._path(data[offset + header:offset + length])
                except OSError:
                    path = None
                if path and mask & _OPEN_EXEC:
                    self._program_started(pid, path)
                if path and mask & _CHANGES:
                    self._changed(path, mask & _CHANGES, pid)
            offset += length

    def _path(self, info: bytes) -> Optional[str]:
        """Folder handle + file name -> path."""
        offset = 0
        while offset + 4 <= len(info):
            kind, _, length = struct.unpack_from("=BBH", info, offset)
            if length < 4:
                return None
            if kind == _INFO_DFID_NAME:
                body = info[offset + 4:offset + length]
                handle_bytes = struct.unpack_from("=I", body, 8)[0]
                end = 16 + handle_bytes
                name = os.fsdecode(body[end:].split(b"\0", 1)[0])
                folder = self._folder(body[:end])
                if folder is None:
                    return None
                return folder if name in ("", ".") else os.path.join(folder, name)
            offset += length
        return None

    def _folder(self, key: bytes) -> Optional[str]:
        now = time.monotonic()
        cached = self._folders.get(key)
        if cached and now - cached[0] < 1.0:             # short: the folder may be renamed
            return cached[1]
        mount = self._mounts.get(struct.unpack_from("=Q", key)[0])
        path = None
        if mount is not None:
            handle = ctypes.create_string_buffer(key[8:])
            try:
                fd = self._call(self._libc.open_by_handle_at, mount, handle, _O_PATH)
            except OSError:
                fd = -1                                   # the folder is gone
            if fd >= 0:
                try:
                    path = os.readlink(f"/proc/self/fd/{fd}").removesuffix(" (deleted)")
                finally:
                    os.close(fd)
        if len(self._folders) > 5000:
            self._folders.clear()
        self._folders[key] = (now, path)
        return path

    # ─── Processes ────────────────────────────────────────────────────────────

    def _program_started(self, pid: int, exe: str) -> None:
        if os.path.basename(exe).startswith("ld-"):      # the loader, opened for every program
            return
        info = self._read_process(pid)
        # Too early (still the shell that starts it) or too late (gone): the kernel's word counts
        if info is None or info["exe"] != exe:
            old = info or {}
            info = {**process_attribution.get_process_info(None), "pid": pid, "exe": exe,
                    "process_name": os.path.basename(exe)[:15], "username": old.get("username", "unknown"),
                    "uid": old.get("uid", -1), "ppid": old.get("ppid"), "parent_name": old.get("parent_name"),
                    "cmdline": None}
        self._programs[pid] = {**info, "attribution_source": SOURCE, "attribution_confidence": CONFIDENCE}
        self._programs.move_to_end(pid)
        self._live.pop(pid, None)
        if len(self._programs) > _MAX_PROGRAMS:
            self._programs.popitem(last=False)

    @staticmethod
    def _read_process(pid: int) -> Optional[dict]:
        if not os.path.exists(f"/proc/{pid}"):
            return None
        info = process_attribution.read_proc(pid, SOURCE, CONFIDENCE)
        return info if info["process_name"] != "unknown" else None

    def _process(self, pid: int) -> dict:
        now = time.monotonic()
        cached = self._live.get(pid)
        if cached and now - cached[0] < 1.0:
            return cached[1]
        started, live = self._programs.get(pid), self._read_process(pid)
        info = live or started
        if info is None:
            info = {**process_attribution.get_process_info(None), "pid": pid, "process_name": "exited",
                    "attribution_source": SOURCE, "attribution_confidence": CONFIDENCE}
        elif live and started and not live["exe"] and started["exe"]:
            info = {**live, "exe": started["exe"]}       # exiting: /proc is already half empty
        if len(self._live) > 2000:
            self._live.clear()
        self._live[pid] = (now, info)
        return info

    def _changed(self, path: str, mask: int, pid: int) -> None:
        if path != self._real_root and not path.startswith(self._real_root.rstrip("/") + "/"):
            return
        path = self._root.rstrip("/") + path[len(self._real_root.rstrip("/")):] or "/"     # as the monitor writes it
        now, info = time.time(), self._process(pid)
        with self._lock:
            entries = self._changes.get(path)
            if entries is None:
                entries = self._changes[path] = deque(maxlen=16)
            if entries and entries[-1][1] == mask and entries[-1][2].get("pid") == pid:
                entries.pop()                            # the same program writing on and on
            entries.append((now, mask, info))
            self._changes.move_to_end(path)
            while self._changes:
                oldest = next(iter(self._changes.values()))
                if len(self._changes) <= _MAX_PATHS and oldest[-1][0] > now - _KEEP_SECS:
                    break
                self._changes.popitem(last=False)
