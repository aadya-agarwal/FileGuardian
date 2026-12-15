"""
start_monitoring() must not return before the OS watch is actually live.

On slow machines (GitHub's Windows runners) the watchdog thread can take well
over 300 ms to register the watch with the OS, and every change made in that
window was silently lost: it made three CI tests fail and, in production, meant
the first changes after (re)starting monitoring or switching folders vanished.
"""
import os
import tempfile
import threading
import time

import pytest

from core import monitor
from database import db

ARMING_DELAY = 1.0   # seconds: simulate a slow machine


class SlowObserver(monitor.Observer):
    """An Observer whose watch only goes live ARMING_DELAY seconds after start()."""

    def start(self):
        real_start = super().start

        def arm_later():
            time.sleep(ARMING_DELAY)
            real_start()

        self._arming = threading.Thread(target=arm_later, daemon=True)
        self._arming.start()

    def is_alive(self):
        # Looks alive as soon as start() was called, like a real started observer
        return hasattr(self, "_arming") or super().is_alive()

    def stop(self):
        if hasattr(self, "_arming"):
            self._arming.join()                     # finish arming before stopping
        super().stop()

    def join(self, timeout=None):
        if super().is_alive():
            super().join(timeout)


@pytest.fixture
def slow_observer(monkeypatch):
    monkeypatch.setattr(monitor, "Observer", SlowObserver)
    monitor.stop_monitoring()
    yield
    monitor.stop_monitoring()


def _recorded(fragment: str, timeout: float = 5.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        monitor.drain(timeout=0.5)
        if any(fragment in e["file_path"] for e in db.get_events(limit=300)):
            return True
        time.sleep(0.1)
    return False


def test_change_right_after_start_is_not_lost(slow_observer):
    db.init_db()
    root = tempfile.mkdtemp(prefix="fg_ready_")
    monitor.start_monitoring(root)                    # must only return once the watch is live
    name = f"first_change_{time.time_ns()}.txt"
    with open(os.path.join(root, name), "w") as fh:  # no sleep: write immediately
        fh.write("x")
    assert _recorded(name), "a change made right after start_monitoring() was lost"


def test_events_arrive_quickly():
    """
    A change must be recorded well under a second after it happens. watchdog 7 on
    Windows batches events for ~1 s by default; monitor._new_observer() passes a
    0.1 s timeout to keep detection prompt, and this test guards that.
    """
    db.init_db()
    root = tempfile.mkdtemp(prefix="fg_latency_")
    try:
        assert monitor.start_monitoring(root)
        name = f"latency_{time.time_ns()}.txt"
        started = time.monotonic()
        with open(os.path.join(root, name), "w") as fh:
            fh.write("x")
        while time.monotonic() - started < 5:
            if any(name in e["file_path"] for e in db.get_events(limit=50)):
                break
            time.sleep(0.02)
        elapsed = time.monotonic() - started
    finally:
        monitor.stop_monitoring()
    # 150 ms de-duplication window + processing; ~1.15 s here would mean OS events are being batched
    assert elapsed < 0.9, f"event took {elapsed:.2f} s to be recorded"


def test_start_monitoring_reports_readiness():
    db.init_db()
    root = tempfile.mkdtemp(prefix="fg_ready_ok_")
    try:
        assert monitor.start_monitoring(root) is True
    finally:
        monitor.stop_monitoring()


def test_probe_files_are_never_recorded_and_are_cleaned_up():
    db.init_db()
    root = tempfile.mkdtemp(prefix="fg_probe_")
    try:
        monitor.start_monitoring(root)
        monitor.drain(timeout=2)
    finally:
        monitor.stop_monitoring()
    assert not any(n.startswith(monitor.PROBE_PREFIX) for n in os.listdir(root))
    assert not any(monitor.PROBE_PREFIX in e["file_path"] for e in db.get_events(limit=300))


def test_read_only_folder_falls_back_instead_of_failing(monkeypatch):
    db.init_db()
    root = tempfile.mkdtemp(prefix="fg_ro_")
    real_open = open

    def refuse_probe(path, *args, **kwargs):
        if monitor.PROBE_PREFIX in str(path):
            raise PermissionError("read-only")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", refuse_probe)
    try:
        assert monitor.start_monitoring(root) is False   # could not confirm, but monitoring still started
        assert monitor.is_running()
    finally:
        monkeypatch.undo()
        monitor.stop_monitoring()


@pytest.mark.skipif(os.name == "nt", reason="creating links needs extra rights on Windows")
def test_a_watched_folder_that_is_a_link_is_not_a_blind_spot(tmp_path):
    """inotify watched the link itself, so not one change in the folder was ever reported."""
    db.init_db()
    real, link = tmp_path / "real", tmp_path / "link"
    real.mkdir()
    link.symlink_to(real)
    try:
        assert monitor.start_monitoring(str(link))
        (link / "seen.txt").write_text("x")
        deadline = time.time() + 20
        while time.time() < deadline and not any(e["file_path"].endswith("real/seen.txt") for e in db.get_events(limit=50)):
            time.sleep(0.05)
        assert any(e["file_path"] == os.path.realpath(real / "seen.txt") for e in db.get_events(limit=50))
    finally:
        monitor.stop_monitoring()
