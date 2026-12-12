"""
FileGuardian – the single rule for which paths the web interface may look at.

Every route that takes a path from the user must go through monitored_path(), so a
page cannot be forgotten the way /file-detail once was: it showed the metadata of
any file on the machine, including on the public demo, while the API refused.
"""
import os
from typing import Optional

from core import monitor
from database import db


def _allowed_roots() -> set:
    roots = {p["path"] for p in db.get_monitored_paths() if p.get("path")}
    if monitor.get_watch_dir():
        roots.add(monitor.get_watch_dir())
    return roots


def _canonical(path: str) -> str:
    # realpath also resolves "..", symlinks and Windows short names
    return os.path.normcase(os.path.realpath(os.path.abspath(path)))


def monitored_path(path: str) -> Optional[str]:
    """The absolute path if it lies inside a monitored folder, otherwise None."""
    if not path:
        return None
    real = _canonical(path)
    for root in _allowed_roots():
        root_real = _canonical(root)
        if real == root_real or real.startswith(root_real.rstrip(os.sep) + os.sep):
            return os.path.abspath(path)
    return None
