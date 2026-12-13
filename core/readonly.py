"""
FileGuardian – making a folder read-only, and putting it back exactly as it was.

Linux/macOS: the write permission bits are removed from the folder and everything in it.
Windows:     one "deny" permission for Everyone is added to the folder. Windows passes it on
             to what is inside, so taking that one entry away restores the folder.

Both block editing, creating, renaming and deleting, and leave reading alone. Neither stops
a program that already has a file open for writing, nor someone who may change permissions
(the owner, an administrator, root): this slows an attack down, it is not a vault.

What is needed to undo a lock is handed to `save` before anything is changed, so a crash
half-way can always be undone.
"""
import logging
import os
import re
import stat
import subprocess
from typing import Callable, Dict, Iterator, List, Optional

import config

logger = logging.getLogger(__name__)

WRITE_BITS = 0o222


class LockError(Exception):
    """The folder could not be locked or unlocked; the message is meant for the user."""


# ─── What the lock did to permissions (Linux/macOS) ───────────────────────────
# path -> permissions before the lock. The integrity check compares with these, so that
# FileGuardian's own lock is not reported as somebody tampering with permissions.
_original_modes: Dict[str, int] = {}


def remember_modes(restore: dict) -> None:
    _original_modes.update(restore.get("modes", {}))


def octal_without_lock(path: str, octal: str) -> str:
    """The permissions `path` would have if its folder were not locked."""
    original = _original_modes.get(path)
    try:
        if original is not None and int(octal, 8) == original & ~WRITE_BITS:
            return format(original, "o").zfill(len(octal))
    except ValueError:
        pass
    return octal


# ─── Walking ──────────────────────────────────────────────────────────────────

def _is_link(st: os.stat_result) -> bool:
    """Symlinks and Windows junctions lead out of the folder, so they are never followed."""
    return stat.S_ISLNK(st.st_mode) or \
        getattr(st, "st_reparse_tag", 0) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1)


def _walk(folder: str, folders_only: bool = False) -> Iterator[tuple]:
    """(path, lstat) of the folder and every file and folder in it, parents first."""
    pending = [folder]
    while pending:
        path = pending.pop()
        try:
            st = os.lstat(path)
            if _is_link(st) or not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                continue
            yield path, st
            if stat.S_ISDIR(st.st_mode):
                with os.scandir(path) as entries:
                    pending.extend(e.path for e in entries if not folders_only or e.is_dir(follow_symlinks=False))
        except OSError as exc:
            logger.debug("Skipped while walking %s: %s", path, exc)


# ─── Linux/macOS ──────────────────────────────────────────────────────────────

def _lock_posix(folder: str, save: Callable[[dict], None], expected: Dict[str, int]) -> List[str]:
    modes: Dict[str, int] = {}
    failed = set()
    try:
        # Folders first: that takes milliseconds and already stops creating, renaming and deleting.
        # Nothing new can appear after it, so the second pass, for the files, cannot miss any.
        for folders_only in (True, False):
            batch = {}
            for path, st in _walk(folder, folders_only):
                mode = stat.S_IMODE(st.st_mode)
                if mode & WRITE_BITS and path not in failed:
                    batch[path] = mode
            # setdefault: if something undid the first pass, the first value is the real original
            for path, mode in batch.items():
                modes.setdefault(path, mode)
            save({"modes": modes})
            for path, mode in batch.items():
                expected[path] = mode & ~WRITE_BITS
                try:
                    os.chmod(path, mode & ~WRITE_BITS)
                except OSError as exc:
                    if path == folder:
                        raise LockError("FileGuardian is not allowed to change its permissions") from exc
                    logger.warning("Could not make %s read-only: %s", path, exc)
                    failed.add(path)
                    modes.pop(path, None)
        if os.stat(folder).st_mode & WRITE_BITS:
            raise LockError("this drive ignores permission changes")
    except (LockError, OSError):
        _unlock_posix(folder, {"modes": modes}, expected)
        raise
    save({"modes": modes})
    remember_modes({"modes": modes})
    return sorted(failed)


def _unlock_posix(folder: str, restore: dict, expected: Dict[str, int]) -> List[str]:
    failed = []
    for path, mode in restore.get("modes", {}).items():
        _original_modes.pop(path, None)
        try:
            st = os.lstat(path)
            # Somebody changed it since: that decision stands
            if _is_link(st) or stat.S_IMODE(st.st_mode) != mode & ~WRITE_BITS:
                continue
            expected[path] = mode
            os.chmod(path, mode)
        except FileNotFoundError:
            continue
        except OSError as exc:
            logger.warning("Could not restore the permissions of %s: %s", path, exc)
            failed.append(path)
    return failed


# ─── Windows ──────────────────────────────────────────────────────────────────

_EVERYONE = "*S-1-1-0"            # the account's name is translated in other Windows languages
# Write data, append, write attributes, delete, delete child. Listed one by one because the
# simple "W" also denies SYNCHRONIZE, without which files cannot even be opened for reading.
_DENY_WRITES = "(WD,AD,WEA,WA,DE,DC)"
_OUR_ENTRIES = ("(D;OICI;DCLCRPDTCRSD;;;WD)", "(D;;DCLCRPDTCRSD;;;WD)")   # the same, in SDDL


def _sddl(path: str) -> str:
    """The access list of a file or folder in Windows' text format, or '' if it cannot be read."""
    import ctypes
    from ctypes import wintypes
    advapi32, kernel32 = ctypes.WinDLL("advapi32"), ctypes.WinDLL("kernel32")
    dacl_only, needed = 4, wintypes.DWORD()
    advapi32.GetFileSecurityW(path, dacl_only, None, 0, ctypes.byref(needed))
    descriptor = ctypes.create_string_buffer(needed.value or 1)
    if not advapi32.GetFileSecurityW(path, dacl_only, descriptor, needed, ctypes.byref(needed)):
        return ""
    text = wintypes.LPWSTR()
    if not advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor, 1, dacl_only, ctypes.byref(text), None):
        return ""
    try:
        return text.value or ""
    finally:
        kernel32.LocalFree(ctypes.cast(text, ctypes.c_void_p))


def _icacls(path: str, *args: str) -> None:
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "icacls.exe")
    done = subprocess.run([exe, path, *args], capture_output=True, text=True, errors="replace",
                          creationflags=subprocess.CREATE_NO_WINDOW)
    if done.returncode != 0:
        logger.warning("icacls failed on %s: %s", path, (done.stderr or done.stdout).strip())
        raise LockError("FileGuardian is not allowed to change its permissions")


def _has_other_deny(path: str) -> bool:
    """Does it already deny Everyone something? Undoing the lock would remove that entry as well."""
    return any("ID" not in flags and entry not in _OUR_ENTRIES
               for entry, flags in re.findall(r"(\(D;([A-Z]*);[^)]*;WD\))", _sddl(path)))


def _deny_writes(path: str, is_dir: bool) -> None:
    try:
        _icacls(path, "/deny", _EVERYONE + ":" + ("(OI)(CI)" if is_dir else "") + _DENY_WRITES)
    except LockError:
        _allow_writes(path)           # in case it was applied to a part of the folder
        raise


def _allow_writes(path: str) -> bool:
    try:
        _icacls(path, "/remove:d", _EVERYONE)
        return True
    except LockError:
        return False


def _lock_windows(folder: str, save: Callable[[dict], None], expected: Dict[str, int]) -> List[str]:
    if _has_other_deny(folder):
        raise LockError("it already has its own 'deny Everyone' permission")
    save({"extra": []})
    _deny_writes(folder, True)
    # Files and folders set not to inherit permissions did not receive the entry: add it there
    separate = {path: stat.S_ISDIR(st.st_mode) for path, st in _walk(folder)
                if path != folder and _sddl(path).startswith("D:P")}
    failed = [path for path in separate if _has_other_deny(path)]
    extra = [path for path in separate if path not in failed]
    save({"extra": extra})
    for path in extra:
        try:
            _deny_writes(path, separate[path])
        except LockError:
            failed.append(path)
    return failed


def _unlock_windows(folder: str, restore: dict, expected: Dict[str, int]) -> List[str]:
    if not _allow_writes(folder):
        raise LockError("FileGuardian is not allowed to change its permissions")
    return [path for path in restore.get("extra", []) if os.path.lexists(path) and not _allow_writes(path)]


# ─── Public API ───────────────────────────────────────────────────────────────

def lock(folder: str, save: Callable[[dict], None], expected: Optional[Dict[str, int]] = None) -> List[str]:
    """
    Make `folder` read-only. `save(restore)` is called with what unlock() needs, always before
    the matching change. `expected` is filled with the permissions FileGuardian itself sets.
    Returns the files that could not be locked; raises LockError if the folder itself could not.
    """
    return (_lock_windows if config.IS_WINDOWS else _lock_posix)(folder, save, {} if expected is None else expected)


def unlock(folder: str, restore: dict, expected: Optional[Dict[str, int]] = None) -> List[str]:
    """Undo lock(). Returns the files whose permissions could not be restored."""
    return (_unlock_windows if config.IS_WINDOWS else _unlock_posix)(
        folder, restore, {} if expected is None else expected)
