"""
FileGuardian ignores its own database and logs, and nothing else.

It used to ignore every *.db and *.log file, so a protected customers.db could be changed
or deleted without an alert. Its own files must stay ignored however they are reached:
recording an event writes to the database, so watching that file would never stop.
"""
import os
import tempfile
import time

import pytest

import config
from core import monitor, policy_engine
from database import db


@pytest.fixture
def folder(monkeypatch):
    db.init_db()
    for attr in ("PROTECTED_FILES", "APPROVED_PROCESSES"):
        monkeypatch.setattr(config, attr, [])
    monkeypatch.setattr(policy_engine, "refresh_rules_from_db", lambda: None)   # keep the settings above
    yield os.path.realpath(tempfile.mkdtemp(prefix="fg_own_"))
    monitor.stop_monitoring()


def _write(path, text="original"):
    with open(path, "w") as fh:
        fh.write(text)
    return path


def _alert(path, rule_id, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        monitor.drain(timeout=0.5)
        if any(e["file_path"] == path and e["rule_id"] == rule_id for e in db.get_events(limit=300)):
            return True
        time.sleep(0.05)
    return False


# A user's own file may even share FileGuardian's file name
@pytest.mark.parametrize("name", ["customers.db", "access.log", "fileguardian.db"])
def test_protected_databases_and_logs_are_watched(folder, name):
    path = _write(os.path.join(folder, name))
    config.PROTECTED_FILES = [path]
    assert monitor.start_monitoring(folder)
    _write(path, "tampered")
    assert _alert(path, "PROTECTED_MODIFY"), f"a change to the protected {name} raised no alert"
    os.remove(path)
    assert _alert(path, "PROTECTED_DELETE"), f"deleting the protected {name} raised no alert"


def test_own_files_are_ignored():
    for path in (config.DB_PATH, config.DB_PATH + "-wal", config.DB_PATH + "-shm", config.DB_PATH + "-journal",
                 config.LOG_FILE, config.DATA_DIR, os.path.join(config.DATA_DIR, ".secret_key")):
        assert monitor._is_internal_path(os.path.abspath(path)), path
    assert not monitor._is_internal_path(os.path.abspath(config.DATA_DIR) + "_backup")


def test_own_database_is_ignored_when_reached_through_a_link(folder):
    link = os.path.join(folder, "link")
    try:
        os.symlink(config.DATA_DIR, link, target_is_directory=True)
    except OSError:
        pytest.skip("this account may not create symbolic links")
    assert monitor._is_internal_path(os.path.join(link, os.path.basename(config.DB_PATH) + "-wal"))


@pytest.mark.skipif(os.name != "nt", reason="Windows file names ignore case")
def test_own_database_is_ignored_in_any_case():
    assert monitor._is_internal_path(os.path.abspath(config.DB_PATH).upper())


def test_watching_the_folder_that_holds_our_database_does_not_loop(folder, monkeypatch):
    """Every recorded event writes to the database: if that were an event too, it would never end."""
    for attr, name in (("DATA_DIR", "data"), ("LOG_DIR", "logs")):
        monkeypatch.setattr(config, attr, os.path.join(folder, name))
        os.mkdir(os.path.join(folder, name))
    monkeypatch.setattr(config, "DB_PATH", os.path.join(folder, "data", "fileguardian.db"))
    db.init_db()
    assert monitor.start_monitoring(folder)
    path = _write(os.path.join(folder, "note.txt"))
    time.sleep(1.5)
    monitor.drain(timeout=1)
    assert {e["file_path"] for e in db.get_events(limit=300)} == {path}
    monitor.stop_monitoring()                         # before the database path is put back


def test_busy_logs_and_databases_do_not_count_as_a_burst_of_changes(monkeypatch):
    """They change all the time by design: flagging that would bury real alerts."""
    monkeypatch.setattr(config, "REPEATED_ACCESS_THRESHOLD", 3)
    for name, flagged in (("server.log", False), ("shop.db-wal", False), ("report.txt", True)):
        path = os.path.abspath(f"/srv/{time.time_ns()}/{name}")
        results = [policy_engine.rule_repeated_access({"operation": "MODIFY", "file_path": path}) for _ in range(5)]
        assert any(results) is flagged, name
