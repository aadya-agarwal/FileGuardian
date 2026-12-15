"""
Attribute changes and event counts under watchdog 7.

watchdog 7 reports chmod/chown and timestamp-only changes as FileAttribEvent instead
of a modification. Unhandled, a pure `chmod 777` was silently ignored; handled
naively, every `touch` (or, on Windows, every read) would look like a permission
change. It also batches Windows events, and its queue merged repeated writes that
arrived in one batch, which undercounted the REPEATED_ACCESS rule.
"""
import os
import stat
import tempfile
import threading
import time

import pytest

from core import monitor
from database import db

IS_WINDOWS = os.name == "nt"
# Windows has no permission bits: os.chmod there only toggles the read-only attribute.
LOOSEN = stat.S_IREAD if IS_WINDOWS else 0o777


@pytest.fixture
def watched():
    """A freshly watched folder plus a list that collects every recorded event."""
    db.init_db()
    root = tempfile.mkdtemp(prefix="fg_attrib_")
    seen, lock = [], threading.Lock()

    def collect(ev):
        with lock:
            seen.append(dict(ev))

    def events(name, op=None):
        with lock:
            return [e for e in seen if os.path.basename(e["file_path"]) == name
                    and (op is None or e["operation"] == op)]

    monitor.add_event_callback(collect)
    try:
        yield root, events
    finally:
        monitor.remove_event_callback(collect)
        monitor.stop_monitoring()
        for name in os.listdir(root):                     # undo read-only so cleanup works
            os.chmod(os.path.join(root, name), stat.S_IREAD | stat.S_IWRITE)


def _wait_for(predicate, timeout=20.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        monitor.drain(timeout=0.5)
        if predicate():
            return True
        time.sleep(0.05)
    return False


def _settle():
    """Let in-flight events (and the 150 ms correlator window) finish."""
    time.sleep(0.4)
    monitor.drain(timeout=2)
    time.sleep(0.2)


def _start(root):
    assert monitor.start_monitoring(root)
    monitor._attr_seed_thread.join(timeout=5)


def test_pure_permission_change_is_detected(watched):
    root, events = watched
    _start(root)
    path = os.path.join(root, "perm.txt")
    with open(path, "w") as fh:
        fh.write("x")
    _settle()

    os.chmod(path, LOOSEN)                                # chmod 777 (Linux) / read-only (Windows)
    assert _wait_for(lambda: events("perm.txt", "CHMOD")), "a pure permission change was not recorded"
    ev = events("perm.txt", "CHMOD")[0]
    # 0o777 is world-writable, so the higher-severity PERMISSION_DRIFT rule may take precedence
    assert ev["rule_id"] in ("PERM_CHANGE", "PERMISSION_DRIFT")
    assert ev["status"] == "SUSPICIOUS"


def test_permission_change_on_file_that_existed_before_monitoring(watched):
    root, events = watched
    path = os.path.join(root, "old.txt")
    with open(path, "w") as fh:
        fh.write("x")
    _start(root)

    os.chmod(path, LOOSEN)
    assert _wait_for(lambda: events("old.txt", "CHMOD")), "chmod on a pre-existing file was not recorded"


def test_timestamp_only_change_is_not_a_permission_change(watched):
    root, events = watched
    path = os.path.join(root, "touched.txt")
    with open(path, "w") as fh:
        fh.write("x")
    _start(root)                                          # pre-existing file: baseline from the start-up scan

    os.utime(path, (1_000_000, 1_000_000))                # touch
    with open(path) as fh:                                # a read: on Windows a last-access update
        fh.read()
    _settle()
    time.sleep(0.5)
    _settle()
    assert events("touched.txt") == [], f"timestamp/read noise was recorded: {events('touched.txt')}"


def test_repeated_writes_in_one_batch_are_all_counted(watched):
    root, events = watched
    path = os.path.join(root, "burst.txt")
    with open(path, "w") as fh:
        fh.write("x")
    _start(root)

    for _ in range(5):                                    # back to back: one watchdog batch
        with open(path, "a") as fh:
            fh.write("y")
    def count():
        return sum(e.get("access_count", 1) for e in events("burst.txt", "MODIFY"))
    deadline = time.time() + 15                           # slow machines report late, but must not lose any
    while time.time() < deadline and count() < 5:
        time.sleep(0.05)
    total = count()
    assert total >= 5, f"only {total} of 5 writes were counted"


@pytest.mark.parametrize("prev, cur, expected", [
    (None, (0o644, 0, 0, 0, 1), True),                    # unknown file: report rather than miss
    ((0o644, 0, 0, 0, 1), None, False),                   # deleted meanwhile: DELETE reports it
    ((0o644, 0, 0, 0, 1), (0o777, 0, 0, 0, 1), True),     # chmod
    ((0o644, 0, 0, 0, 1), (0o644, 1000, 0, 0, 1), True),  # chown
    ((0o666, 0, 0, 0, 1), (0o666, 0, 0, 1, 1), True),     # Windows read-only / hidden flag
    ((0o644, 0, 0, 0, 1), (0o644, 0, 0, 0, 2), False),    # touch: only the timestamp moved
])
def test_attr_change_is_real(prev, cur, expected):
    assert monitor._attr_change_is_real(prev, cur) is expected


def test_windows_acl_change_counts_only_on_windows(monkeypatch):
    sig = (0o666, 0, 0, 0, 1)                             # nothing stat() can see changed, timestamps too
    monkeypatch.setattr(monitor, "IS_WINDOWS", True)
    assert monitor._attr_change_is_real(sig, sig) is True
    monkeypatch.setattr(monitor, "IS_WINDOWS", False)
    assert monitor._attr_change_is_real(sig, sig) is False
