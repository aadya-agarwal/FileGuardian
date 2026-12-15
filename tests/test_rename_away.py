"""
Renaming a file must not be a way around the rules that watch it.

Only the new name of a renamed file used to be recorded, so `mv payroll.csv notes.txt`
made a protected (or baselined, or sensitive) file disappear without an alert. These
tests use a real watched folder, because the gap was in how OS events are translated.
"""
import os
import sys
import tempfile
import time

import pytest

import config
from core import fim, monitor, policy_engine
from database import db


@pytest.fixture
def folder(monkeypatch):
    """A real watched folder; policy is set in memory and restored afterwards."""
    db.init_db()
    for attr in ("PROTECTED_FILES", "PROTECTED_EXTENSIONS", "APPROVED_PROCESSES", "REPEATED_ACCESS_THRESHOLD"):
        monkeypatch.setattr(config, attr, getattr(config, attr))
    config.PROTECTED_FILES, config.APPROVED_PROCESSES = [], []
    config.REPEATED_ACCESS_THRESHOLD = 1000
    # start_monitoring() reloads the stored policy, which would undo the settings above
    monkeypatch.setattr(policy_engine, "refresh_rules_from_db", lambda: None)
    yield os.path.realpath(tempfile.mkdtemp(prefix="fg_rename_"))
    monitor.stop_monitoring()


def _write(*parts, text="original"):
    path = os.path.join(*parts)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    return path


def _events(folder, path=None):
    return [e for e in db.get_events(limit=500)
            if e["file_path"].startswith(folder) and (path is None or e["file_path"] == path)]


def _wait_for_alert(folder, path, timeout=20.0):
    """The most severe alert recorded for exactly this path, or None."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        monitor.drain(timeout=0.5)
        alerts = [e for e in _events(folder, path) if e["status"] == "SUSPICIOUS"]
        if alerts:
            return next((e for e in alerts if e["severity"] == "CRITICAL"), alerts[0])
        time.sleep(0.05)
    return None


def _settle(folder):
    """Wait until a later change has been recorded, so earlier ones must have been too."""
    marker = _write(folder, f"marker_{time.time_ns()}.txt")
    deadline = time.time() + 20
    while time.time() < deadline and not _events(folder, marker):
        time.sleep(0.05)
    time.sleep(0.3)
    monitor.drain(timeout=1)


# The probe prefix is a name FileGuardian ignores (and ".log" used to be): it must not hide the rename
@pytest.mark.parametrize("new_name", ["harmless.txt", "harmless.log", ".fileguardian-probe-x"])
def test_renaming_a_protected_file_is_flagged(folder, new_name):
    path = _write(folder, "payroll.csv")
    config.PROTECTED_FILES = [path]
    assert monitor.start_monitoring(folder)
    os.rename(path, os.path.join(folder, new_name))
    alert = _wait_for_alert(folder, path)
    assert alert, "renaming a protected file raised no alert"
    assert alert["rule_id"] == "PROTECTED_DELETE" and alert["severity"] == "CRITICAL"
    assert alert["operation"] == "RENAME" and new_name in alert["reason"]


def test_moving_a_protected_file_to_a_subfolder_is_flagged(folder):
    path = _write(folder, "payroll.csv")
    os.mkdir(os.path.join(folder, "sub"))
    config.PROTECTED_FILES = [path]
    assert monitor.start_monitoring(folder)
    os.rename(path, os.path.join(folder, "sub", "payroll.csv"))
    alert = _wait_for_alert(folder, path)
    assert alert and alert["rule_id"] == "PROTECTED_DELETE"


def test_moving_a_protected_file_out_of_the_watched_folder_is_flagged(folder):
    path = _write(folder, "payroll.csv")
    config.PROTECTED_FILES = [path]
    assert monitor.start_monitoring(folder)
    os.rename(path, os.path.join(tempfile.mkdtemp(prefix="fg_elsewhere_"), "payroll.csv"))
    alert = _wait_for_alert(folder, path)
    assert alert and alert["rule_id"] == "PROTECTED_DELETE"


def test_renaming_the_folder_around_a_protected_file_is_flagged(folder):
    path = _write(folder, "finance", "2026", "payroll.csv")
    config.PROTECTED_FILES = [path]
    assert monitor.start_monitoring(folder)
    os.rename(os.path.join(folder, "finance"), os.path.join(folder, "misc"))
    alert = _wait_for_alert(folder, path)
    assert alert and alert["rule_id"] == "PROTECTED_DELETE"
    assert os.path.join(folder, "misc", "2026", "payroll.csv") in alert["reason"]


def test_moving_the_folder_around_a_protected_file_out_is_flagged(folder):
    path = _write(folder, "finance", "payroll.csv")
    config.PROTECTED_FILES = [path]
    assert monitor.start_monitoring(folder)
    monitor._attr_seed_thread.join(5)
    os.rename(os.path.join(folder, "finance"), os.path.join(tempfile.mkdtemp(prefix="fg_elsewhere_"), "finance"))
    alert = _wait_for_alert(folder, path)
    assert alert and alert["rule_id"] == "PROTECTED_DELETE"


@pytest.mark.parametrize("via_folder", [False, True])
def test_renaming_a_baselined_file_is_an_integrity_violation(folder, via_folder):
    path = _write(folder, "etc", "app.conf")
    fim.add_to_baseline(path)
    try:
        assert monitor.start_monitoring(folder)
        if via_folder:
            os.rename(os.path.join(folder, "etc"), os.path.join(folder, "etc_old"))
        else:
            os.rename(path, os.path.join(folder, "etc", "app.bak"))
        alert = _wait_for_alert(folder, path)
        assert alert and alert["rule_id"] == "FIM_FILE_DELETED" and "renamed" in alert["reason"]
    finally:
        fim.remove_from_baseline(path)


def test_renaming_away_a_sensitive_extension_is_flagged(folder):
    path = _write(folder, "server.key")
    config.PROTECTED_EXTENSIONS = [".key"]
    assert monitor.start_monitoring(folder)
    os.rename(path, os.path.join(folder, "server.txt"))
    alert = _wait_for_alert(folder, path)
    assert alert and alert["rule_id"] == "SENSITIVE_EXT"


# ─── No new noise ─────────────────────────────────────────────────────────────

def test_renaming_an_ordinary_file_is_still_one_normal_event(folder):
    path = _write(folder, "draft.txt")
    assert monitor.start_monitoring(folder)
    os.rename(path, os.path.join(folder, "final.txt"))
    _settle(folder)
    assert _events(folder, path) == []
    renamed = _events(folder, os.path.join(folder, "final.txt"))
    assert "RENAME" in [e["operation"] for e in renamed]
    assert all(e["status"] == "NORMAL" for e in renamed)


def test_saving_inside_a_protected_folder_is_a_change_not_a_removal(folder):
    """Editors save by renaming a temporary file over the original: the old temporary name
    is inside the protected folder too, but nothing left it."""
    vault = os.path.join(folder, "vault")
    path = _write(vault, "plan.txt")
    config.PROTECTED_FILES = [vault]
    assert monitor.start_monitoring(folder)
    tmp = _write(vault, "plan.tmp", text="new")
    os.replace(tmp, path)
    _settle(folder)
    assert "PROTECTED_MODIFY" in {e["rule_id"] for e in _events(folder, path)}
    assert "PROTECTED_DELETE" not in {e["rule_id"] for e in _events(folder, tmp)}


def test_deleting_a_folder_reports_each_protected_file_once(folder):
    path = _write(folder, "finance", "payroll.csv")
    never_existed = os.path.join(folder, "finance", "missing.csv")
    config.PROTECTED_FILES = [path, never_existed]
    assert monitor.start_monitoring(folder)
    monitor._attr_seed_thread.join(5)
    os.remove(path)
    time.sleep(0.5)                                   # well past the de-duplication window
    os.rmdir(os.path.join(folder, "finance"))
    _settle(folder)
    assert [e["operation"] for e in _events(folder, path)].count("DELETE") == 1
    assert _events(folder, never_existed) == []


@pytest.mark.skipif(sys.platform != "win32", reason="Windows file names ignore case")
def test_changing_only_the_case_does_not_lose_protection(folder):
    config.PROTECTED_FILES = [os.path.join(folder, "payroll.csv")]
    assert policy_engine.rule_protected_modify(
        {"operation": "MODIFY", "file_path": os.path.join(folder, "PAYROLL.CSV")})
    assert not policy_engine.leaves_protection(os.path.join(folder, "payroll.csv"),
                                               os.path.join(folder, "Payroll.csv"))
