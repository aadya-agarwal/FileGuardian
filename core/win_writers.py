"""
FileGuardian – which process has a file open for writing (Windows, no special rights needed).

NTFS lists the processes using a file. That list alone would blame the wrong program: virus
scanners and search indexers open every new file too, to read it. So each process on it must
also hold a handle to this very file that allows writing. Processes of other users or with
higher rights cannot be inspected and are then not named, rather than guessed.

A program that has already closed the file leaves no trace here; naming it would need ETW,
which needs an administrator.
"""
import ctypes
import functools
import logging
import os
import queue
import threading
import time
from ctypes import wintypes
from typing import List, Optional

logger = logging.getLogger(__name__)

TIMEOUT_SECS = 0.25
_MAX_TIMEOUTS = 3                 # in a row, then leave it alone for a while
PAUSE_SECS = 60.0

_FILE_READ_ATTRIBUTES, _SHARE_ALL, _OPEN_EXISTING, _BACKUP_SEMANTICS = 0x80, 0x7, 3, 0x02000000
_FileProcessIdsUsingFile, _ProcessHandleInformation = 47, 51
_QUERY_AND_DUPLICATE = 0x0400 | 0x0040
_WRITE_OR_APPEND = 0x2 | 0x4
_FILE_TYPE_DISK = 1
_STATUS_INFO_LENGTH_MISMATCH = ctypes.c_long(0xC0000004).value
_INVALID = ctypes.c_void_p(-1).value


class _Handle(ctypes.Structure):
    _fields_ = [("value", ctypes.c_void_p), ("handle_count", ctypes.c_size_t), ("pointer_count", ctypes.c_size_t),
                ("access", wintypes.ULONG), ("type_index", wintypes.ULONG), ("attributes", wintypes.ULONG),
                ("reserved", wintypes.ULONG)]


class _IoStatus(ctypes.Structure):
    _fields_ = [("status", ctypes.c_void_p), ("information", ctypes.c_void_p)]


class _FileInfo(ctypes.Structure):
    _fields_ = [("attributes", wintypes.DWORD), ("times", wintypes.FILETIME * 3), ("volume", wintypes.DWORD),
                ("size_high", wintypes.DWORD), ("size_low", wintypes.DWORD), ("links", wintypes.DWORD),
                ("index_high", wintypes.DWORD), ("index_low", wintypes.DWORD)]


@functools.lru_cache(maxsize=1)
def _libraries():
    kernel32, ntdll = ctypes.WinDLL("kernel32"), ctypes.WinDLL("ntdll")
    H, D = wintypes.HANDLE, wintypes.DWORD
    kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, D, D, ctypes.c_void_p, D, D, H]
    kernel32.CreateFileW.restype = H
    kernel32.OpenProcess.argtypes, kernel32.OpenProcess.restype = [D, wintypes.BOOL, D], H
    kernel32.DuplicateHandle.argtypes = [H, H, H, ctypes.POINTER(H), D, wintypes.BOOL, D]
    kernel32.GetCurrentProcess.restype = H
    kernel32.CloseHandle.argtypes = kernel32.GetFileType.argtypes = [H]
    kernel32.GetFileInformationByHandle.argtypes = [H, ctypes.POINTER(_FileInfo)]
    ntdll.NtQueryInformationFile.argtypes = [H, ctypes.c_void_p, ctypes.c_void_p, wintypes.ULONG, ctypes.c_int]
    ntdll.NtQueryInformationProcess.argtypes = [H, ctypes.c_int, ctypes.c_void_p, wintypes.ULONG, ctypes.c_void_p]
    ntdll.NtQueryInformationFile.restype = ntdll.NtQueryInformationProcess.restype = ctypes.c_long
    return kernel32, ntdll


def _identity(kernel32, handle) -> Optional[tuple]:
    info = _FileInfo()
    if not kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
        return None
    return info.volume, info.index_high, info.index_low


def _processes_using(ntdll, handle) -> List[int]:
    size = 4096
    while size <= 1 << 20:
        buffer, status = ctypes.create_string_buffer(size), _IoStatus()
        result = ntdll.NtQueryInformationFile(handle, ctypes.byref(status), buffer, size, _FileProcessIdsUsingFile)
        if result == 0:
            count = ctypes.cast(buffer, ctypes.POINTER(wintypes.ULONG))[0]
            ids = ctypes.cast(ctypes.byref(buffer, ctypes.sizeof(ctypes.c_size_t)), ctypes.POINTER(ctypes.c_size_t))
            return [ids[i] for i in range(count)]
        if result != _STATUS_INFO_LENGTH_MISMATCH:
            return []
        size *= 4
    return []


def _handles_of(ntdll, process) -> list:
    size, needed = 64 * 1024, wintypes.ULONG()
    for _ in range(6):
        buffer = ctypes.create_string_buffer(size)
        result = ntdll.NtQueryInformationProcess(process, _ProcessHandleInformation, buffer, size, ctypes.byref(needed))
        if result == 0:
            count = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_size_t))[0]
            start = 2 * ctypes.sizeof(ctypes.c_size_t)
            return list((_Handle * count).from_buffer_copy(buffer, start))
        if result != _STATUS_INFO_LENGTH_MISMATCH:
            return []
        size = max(size * 2, needed.value + 16 * 1024)
    return []


def _may_write(kernel32, ntdll, pid: int, identity: tuple) -> bool:
    """Does the process hold a handle to this file that allows writing?"""
    process = kernel32.OpenProcess(_QUERY_AND_DUPLICATE, False, pid)
    if not process:
        return False
    try:
        for handle in _handles_of(ntdll, process):
            if not handle.access & _WRITE_OR_APPEND:
                continue
            copy = wintypes.HANDLE()
            # Asking for no access at all: enough to see which file it is
            if not kernel32.DuplicateHandle(process, handle.value, kernel32.GetCurrentProcess(), ctypes.byref(copy),
                                            _FILE_READ_ATTRIBUTES, False, 0):
                continue
            try:
                if kernel32.GetFileType(copy) == _FILE_TYPE_DISK and _identity(kernel32, copy) == identity:
                    return True
            finally:
                kernel32.CloseHandle(copy)
        return False
    finally:
        kernel32.CloseHandle(process)


def _find(path: str) -> Optional[int]:
    kernel32, ntdll = _libraries()
    # Attributes only, sharing everything: never in the way of the program that owns the file
    file = kernel32.CreateFileW(path, _FILE_READ_ATTRIBUTES, _SHARE_ALL, None, _OPEN_EXISTING, _BACKUP_SEMANTICS, None)
    if not file or file == _INVALID:
        return None
    try:
        identity = _identity(kernel32, file)
        pids = [p for p in _processes_using(ntdll, file) if p not in (0, 4, os.getpid())]
        writers = [p for p in pids if identity and _may_write(kernel32, ntdll, p, identity)]
        return writers[0] if len(writers) == 1 else None      # two candidates: no proof for either
    finally:
        kernel32.CloseHandle(file)


# ─── With a time limit ────────────────────────────────────────────────────────
# Windows can block for as long as it likes when asked about certain handles of other
# programs (pipes in use). The event pipeline must not wait for that.

_requests: "queue.Queue" = queue.Queue()
_thread: Optional[threading.Thread] = None
_timeouts = 0
_paused_until = 0.0


def _run() -> None:
    while True:
        path, answer = _requests.get()
        if not _requests.empty():
            continue                      # nobody waits for this one any more
        try:
            answer.put(_find(path))
        except Exception as exc:
            logger.debug("Could not look up who writes to %s: %s", path, exc)
            answer.put(None)


def writer_of(path: str) -> Optional[int]:
    """The one process that has `path` open for writing, or None if that cannot be shown."""
    global _thread, _timeouts, _paused_until
    if time.monotonic() < _paused_until:
        return None
    if _thread is None or not _thread.is_alive():
        _thread = threading.Thread(target=_run, daemon=True, name="win-writers")
        _thread.start()
    answer: "queue.Queue" = queue.Queue()
    _requests.put((path, answer))
    try:
        result = answer.get(timeout=TIMEOUT_SECS)
        _timeouts = 0
        return result
    except queue.Empty:
        _timeouts += 1
        if _timeouts >= _MAX_TIMEOUTS:
            _timeouts, _paused_until = 0, time.monotonic() + PAUSE_SECS
            logger.info("Windows is slow to answer who writes to a file; not asking for %.0f s", PAUSE_SECS)
        return None
