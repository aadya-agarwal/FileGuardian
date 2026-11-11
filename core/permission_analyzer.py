"""
FileGuardian – File Permission Analyzer
Reads REAL metadata from the OS filesystem (stat syscall).
Works on both Linux and Windows; Linux path exposes full POSIX metadata.
"""
import os
import stat
import time
import logging
import platform
from typing import Optional

logger = logging.getLogger(__name__)

IS_LINUX = platform.system() == "Linux"

# POSIX permission bit masks
_PERM_BITS = [
    (stat.S_IRUSR, "r"), (stat.S_IWUSR, "w"), (stat.S_IXUSR, "x"),
    (stat.S_IRGRP, "r"), (stat.S_IWGRP, "w"), (stat.S_IXGRP, "x"),
    (stat.S_IROTH, "r"), (stat.S_IWOTH, "w"), (stat.S_IXOTH, "x"),
]


def mode_to_rwx(mode: int) -> str:
    """Convert integer mode to rwx string like 'rw-r--r--'."""
    return "".join(c if mode & bit else "-" for bit, c in _PERM_BITS)


def mode_to_octal(mode: int) -> str:
    """Return 3-digit octal string like '644'."""
    return oct(stat.S_IMODE(mode))[2:]


def file_type_char(mode: int) -> str:
    if stat.S_ISDIR(mode):  return "d"
    if stat.S_ISLNK(mode):  return "l"
    if stat.S_ISFIFO(mode): return "p"
    if stat.S_ISSOCK(mode): return "s"
    if stat.S_ISBLK(mode):  return "b"
    if stat.S_ISCHR(mode):  return "c"
    return "-"


def get_owner_name(uid: int) -> str:
    """Resolve UID → username. Falls back to str(uid) gracefully."""
    if IS_LINUX:
        try:
            import pwd
            return pwd.getpwuid(uid).pw_name
        except (KeyError, ImportError):
            pass
    # Windows has no uid -> name mapping for file owners; report the numeric id
    return str(uid)


def get_group_name(gid: int) -> str:
    """Resolve GID → group name. Falls back to str(gid) gracefully."""
    if IS_LINUX:
        try:
            import grp
            return grp.getgrgid(gid).gr_name
        except (KeyError, ImportError):
            pass
    return str(gid)


def analyze_file(path: str) -> Optional[dict]:
    """
    Return a dict with complete file metadata from the OS.
    Returns None if the file is inaccessible.
    """
    try:
        # Use lstat so symlinks are not followed silently
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except PermissionError as exc:
        logger.warning("Permission denied reading metadata for %s: %s", path, exc)
        return None
    except OSError as exc:
        logger.warning("Cannot stat %s: %s", path, exc)
        return None

    mode      = st.st_mode
    uid       = st.st_uid
    gid       = st.st_gid
    owner     = get_owner_name(uid)
    group     = get_group_name(gid)
    rwx       = mode_to_rwx(mode)
    octal     = mode_to_octal(mode)
    ftype     = file_type_char(mode)
    size      = st.st_size
    mtime     = st.st_mtime
    atime     = st.st_atime
    ctime     = st.st_ctime   # creation on Windows, inode change on Linux

    return {
        "path":         path,
        "owner":        owner,
        "group":        group,
        "uid":          uid,
        "gid":          gid,
        "permissions":  rwx,
        "perm_octal":   octal,
        "file_type":    ftype,
        "file_size":    size,
        "mtime":        mtime,
        "atime":        atime,
        "ctime":        ctime,
        "mtime_iso":    time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(mtime)),
        "atime_iso":    time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(atime)),
        "raw_mode":     mode,
        "full_perm":    ftype + rwx,   # e.g. "-rw-r--r--"
    }


def directory_permissions_summary(directory: str) -> list:
    """
    Return permission metadata for all files in a directory (non-recursive).
    """
    results = []
    try:
        entries = os.scandir(directory)
    except (PermissionError, FileNotFoundError) as exc:
        logger.warning("Cannot scan directory %s: %s", directory, exc)
        return results

    for entry in entries:
        meta = analyze_file(entry.path)
        if meta:
            results.append(meta)
    return results
