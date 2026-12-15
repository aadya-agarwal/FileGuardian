"""
Folder lock: real folders, really made read-only, and put back exactly as they were.
"""
import os
import re
import stat
import subprocess
import sys
import tempfile
import time

import pytest

import config
from app import app as flask_app
from core import auth, fim, folder_lock, monitor, policy_engine, readonly
from core.readonly import LockError
from core.security import csrf_token
from database import db
from routes import locks as lock_routes

CSRF = {"X-CSRF-Token": csrf_token()}
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
pytestmark = pytest.mark.skipif(IS_ROOT, reason="root may write to read-only files")


@pytest.fixture
def folder(monkeypatch):
    """A watched folder with a subfolder 'work' to lock; everything is unlocked afterwards."""
    db.init_db()
    for attr in ("PROTECTED_FILES", "REPEATED_ACCESS_THRESHOLD"):
        monkeypatch.setattr(config, attr, getattr(config, attr))
    config.PROTECTED_FILES, config.REPEATED_ACCESS_THRESHOLD = [], 100_000
    monkeypatch.setattr(policy_engine, "refresh_rules_from_db", lambda: None)
    with db.get_write_db() as conn:
        conn.execute("DELETE FROM folder_locks")
    lock_routes.UNLOCK_ATTEMPTS.reset()
    root = os.path.realpath(tempfile.mkdtemp(prefix="fg_lock_"))
    _write(root, "work", "a.txt")
    _write(root, "work", "deep", "b.txt")
    _write(root, "other", "c.txt")
    monitor.start_monitoring(root)
    folder_lock.start()
    yield root
    for rule in db.get_folder_locks():
        if rule["locked_at"] and os.path.isdir(rule["folder"]):
            folder_lock.unlock(rule["id"], "cleanup")
    folder_lock.stop()
    monitor.stop_monitoring()
    with db.get_write_db() as conn:
        conn.execute("DELETE FROM folder_locks")


@pytest.fixture
def client():
    flask_app.config["TESTING"] = True
    return flask_app.test_client()


def _write(*parts, text="original"):
    path = os.path.join(*parts)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    return path


def _burst(folder, count, start=0):
    """Create files until done or stopped. Returns how many were written."""
    for i in range(start, start + count):
        try:
            _write(folder, f"burst_{i}.txt")
        except PermissionError:
            return i - start
    return count


def _rule(folder, mode="on", threshold=10, auto_unlock_minutes=0):
    return folder_lock.add_rule(folder, mode, threshold, auto_unlock_minutes, "tester")


def _wait(condition, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.05)
    return False


def _locked(rule_id):
    return bool(db.get_folder_lock(rule_id)["locked_at"])


def _lock_events(folder):
    return [e for e in db.get_events(limit=500, rule_id="FOLDER_LOCK") if e["file_path"] == folder]


def _everything_is_blocked(work):
    """Every way of changing the folder fails; reading still works."""
    a = os.path.join(work, "a.txt")
    attempts = {
        "edit": lambda: open(a, "a").close(),
        "edit in a subfolder": lambda: open(os.path.join(work, "deep", "b.txt"), "w").close(),
        "create": lambda: open(os.path.join(work, "new.txt"), "w").close(),
        "create in a subfolder": lambda: open(os.path.join(work, "deep", "new.txt"), "w").close(),
        "new folder": lambda: os.mkdir(os.path.join(work, "newdir")),
        "rename": lambda: os.rename(a, a + ".encrypted"),
        "delete": lambda: os.remove(a),
        "replace": lambda: os.replace(os.path.join(work, "deep", "b.txt"), a),
    }
    for name, attempt in attempts.items():
        with pytest.raises(PermissionError):
            attempt()
            pytest.fail(f"a locked folder allowed: {name}")
    with open(a) as fh:
        assert fh.read() == "original"
    assert sorted(os.listdir(work))[0] == "a.txt"


def _access_list(path):
    """Who may do what, in order. Windows may re-mark an entry as inherited (ID); that grants the same."""
    return [(kind, flags.replace("ID", ""), rest)
            for kind, flags, rest in re.findall(r"\(([A-Z]+);([A-Z]*);([^)]*)\)", readonly._sddl(path))]


def _permissions(root):
    """What a lock may change, for every file and folder."""
    paths = [root] + [os.path.join(d, n) for d, dirs, files in os.walk(root) for n in dirs + files]
    return {p: _access_list(p) if config.IS_WINDOWS else stat.S_IMODE(os.lstat(p).st_mode) for p in paths}


# ─── Locking and unlocking ────────────────────────────────────────────────────

def test_locked_folder_blocks_every_change_and_is_restored_exactly(folder):
    work = os.path.join(folder, "work")
    if not config.IS_WINDOWS:
        os.chmod(os.path.join(work, "a.txt"), 0o640)
        os.chmod(_write(work, "script.sh"), 0o755)
        os.chmod(_write(work, "readonly.txt"), 0o444)
    else:
        subprocess.run(["icacls", os.path.join(work, "a.txt"), "/grant", "*S-1-5-32-546:(RX)"],     # Guests
                       check=True, capture_output=True)
    before = _permissions(work)
    assert all(before.values())
    rule_id = _rule(work)
    folder_lock.lock_now(rule_id, "tester")
    assert _permissions(work) != before
    _everything_is_blocked(work)
    _write(folder, "other", "c.txt", text="the folder next to it still works")
    folder_lock.unlock(rule_id, "tester")
    assert _permissions(work) == before
    _write(work, "a.txt", text="changed")
    os.remove(os.path.join(work, "a.txt"))


def test_a_burst_locks_the_folder(folder):
    work = os.path.join(folder, "work")
    rule_id = _rule(work, threshold=10)
    written = 0
    deadline = time.time() + 20
    while time.time() < deadline and not _locked(rule_id):
        written += _burst(work, 1, start=written)
        time.sleep(0.01)
    assert _wait(lambda: _lock_events(work)), "the burst did not lock the folder"
    _everything_is_blocked(work)
    event = _lock_events(work)[0]
    assert event["severity"] == "CRITICAL" and event["operation"] == "LOCK"
    assert "10 changes" in event["reason"]
    assert _wait(lambda: [i for i in db.get_incidents(limit=50)
                          if i["primary_entity"] == work and i["title"] == "Folder Lock: work"])


def test_fewer_changes_than_the_limit_do_not_lock(folder):
    work = os.path.join(folder, "work")
    rule_id = _rule(work, threshold=10)
    _burst(work, 9)
    _burst(os.path.join(folder, "other"), 30)          # changes elsewhere do not count
    assert not _wait(lambda: _locked(rule_id), timeout=1.5)


def test_reading_does_not_count(folder):
    rule_id = _rule(os.path.join(folder, "work"), threshold=5)
    for _ in range(50):
        with open(os.path.join(folder, "work", "a.txt")) as fh:
            fh.read()
    assert not _wait(lambda: _locked(rule_id), timeout=1.5)


def test_counting_window_and_merging(folder, monkeypatch):
    work = os.path.join(folder, "work")
    _rule(work, threshold=5)
    monkeypatch.setattr(folder_lock, "_jobs", folder_lock.queue.Queue())     # only count, never lock
    now = [1000.0]
    monkeypatch.setattr(folder_lock.time, "monotonic", lambda: now[0])

    def change(*names, after=1.0):
        now[0] += after
        folder_lock.note_change(*(os.path.join(work, n) for n in names))

    for _ in range(10):
        change("same.txt", after=0.01)           # one save, reported many times
    change("old.txt", "new.txt")                 # a rename is one change
    for _ in range(10):
        change("app.log", "data.db")             # logs and databases are not counted
    change("1.txt")
    change("2.txt")
    assert folder_lock._jobs.empty()             # 4 changes so far
    now[0] += 61                                 # too long ago to count
    for i in range(4):
        change(f"late_{i}.txt")
    assert folder_lock._jobs.empty()
    change("fifth.txt")
    assert not folder_lock._jobs.empty()


def test_dry_run_only_reports(folder):
    work = os.path.join(folder, "work")
    rule_id = _rule(work, mode="dry_run", threshold=10)
    assert _burst(work, 40) == 40
    assert _wait(lambda: _lock_events(work))
    time.sleep(0.5)
    events = _lock_events(work)
    assert len(events) == 1 and events[0]["reason"].startswith("Dry run: would have locked")
    assert events[0]["severity"] == "HIGH"
    rule = db.get_folder_lock(rule_id)
    assert not rule["locked_at"] and rule["dry_run_hits"] == 1
    _write(work, "a.txt", text="still writable")


def test_a_lock_is_not_reported_as_tampering(folder):
    """Locking changes permissions on every file; that must raise one alert, not hundreds."""
    work = os.path.join(folder, "work")
    _burst(work, 20)
    time.sleep(0.5)
    monitor.drain(2)
    fim.add_to_baseline(work)
    rule_id = _rule(work)
    folder_lock.lock_now(rule_id, "tester")
    try:
        assert fim.run_full_fim_scan()["metadata_drifts"] == 0
        # A baseline taken while locked must hold the normal permissions, not the locked ones
        fim.add_to_baseline(work)
    finally:
        folder_lock.unlock(rule_id, "tester")
    assert fim.run_full_fim_scan()["metadata_drifts"] == 0
    time.sleep(0.8)
    monitor.drain(2)
    assert [e for e in db.get_events(limit=500) if e["operation"] == "CHMOD" and e["file_path"].startswith(work)] == []
    for path in db.get_fim_paths_at_or_under(work):
        db.delete_fim_baseline(path)


def test_undoing_the_lock_by_hand_is_still_flagged(folder, monkeypatch):
    monkeypatch.setattr(monitor, "_OWN_CHANGE_LAG", 0.5)
    work = os.path.join(folder, "work")
    folder_lock.lock_now(_rule(work), "tester")
    time.sleep(1.2)
    target = os.path.join(work, "a.txt")
    if config.IS_WINDOWS:
        subprocess.run(["icacls", target, "/grant", "*S-1-1-0:(R)"], check=True, capture_output=True)
    else:
        os.chmod(target, 0o644)
    assert _wait(lambda: [e for e in db.get_events(limit=100, rule_id="PERM_CHANGE") if e["file_path"] == target])


def test_links_out_of_the_folder_are_left_alone(folder):
    work, outside = os.path.join(folder, "work"), os.path.join(folder, "other")
    link = os.path.join(work, "link")
    if config.IS_WINDOWS:
        subprocess.run(["cmd", "/c", "mklink", "/J", link, outside], check=True, capture_output=True)
    else:
        os.symlink(outside, link)
    folder_lock.lock_now(_rule(work), "tester")
    _write(outside, "c.txt", text="reached through no link")


@pytest.mark.skipif(not config.IS_WINDOWS, reason="Windows permissions")
def test_files_that_do_not_inherit_permissions_are_locked_too(folder):
    work = os.path.join(folder, "work")
    target = os.path.join(work, "a.txt")
    subprocess.run(["icacls", target, "/inheritance:d"], check=True, capture_output=True)
    before = _permissions(work)
    rule_id = _rule(work)
    folder_lock.lock_now(rule_id, "tester")
    _everything_is_blocked(work)
    folder_lock.unlock(rule_id, "tester")
    assert _permissions(work) == before


@pytest.mark.skipif(not config.IS_WINDOWS, reason="Windows permissions")
def test_an_existing_deny_permission_is_not_lost(folder):
    work = os.path.join(folder, "work")
    subprocess.run(["icacls", work, "/deny", "*S-1-1-0:(X)"], check=True, capture_output=True)
    before = _permissions(work)
    rule_id = _rule(work)
    with pytest.raises(LockError, match="deny Everyone"):
        folder_lock.lock_now(rule_id, "tester")
    assert not _locked(rule_id) and _permissions(work) == before


@pytest.mark.skipif(config.IS_WINDOWS, reason="POSIX permissions")
def test_permissions_changed_while_locked_are_kept(folder):
    work = os.path.join(folder, "work")
    rule_id = _rule(work)
    folder_lock.lock_now(rule_id, "tester")
    os.chmod(os.path.join(work, "a.txt"), 0o400)
    folder_lock.unlock(rule_id, "tester")
    assert stat.S_IMODE(os.stat(os.path.join(work, "a.txt")).st_mode) == 0o400


def test_a_crash_while_locking_can_be_undone(folder, monkeypatch):
    work = os.path.join(folder, "work")
    before = _permissions(work)
    rule_id = _rule(work)
    real, calls = os.chmod, []

    def dies(path, mode, **kw):
        calls.append(path)
        if len(calls) > 2:
            raise KeyboardInterrupt
        real(path, mode, **kw)

    if config.IS_WINDOWS:
        def dies_after(path, *args, _real=readonly._icacls):
            _real(path, *args)
            raise KeyboardInterrupt
        monkeypatch.setattr(readonly, "_icacls", dies_after)
    else:
        monkeypatch.setattr(os, "chmod", dies)
    with pytest.raises(KeyboardInterrupt):
        folder_lock.lock_now(rule_id, "tester")
    monkeypatch.undo()
    folder_lock.stop()
    folder_lock.start()                                  # the restart
    assert _locked(rule_id), "a half-locked folder must be shown as locked"
    folder_lock.unlock(rule_id, "tester")
    assert _permissions(work) == before


def test_lock_survives_a_restart_and_unlocks_by_itself_in_time(folder):
    work = os.path.join(folder, "work")
    rule_id = _rule(work, auto_unlock_minutes=1)
    folder_lock.lock_now(rule_id, "tester")
    folder_lock.stop()
    _everything_is_blocked(work)
    folder_lock.start()
    time.sleep(1.5)
    assert _locked(rule_id)
    db.update_folder_lock(rule_id, unlock_at=time.time() - 1)
    assert _wait(lambda: not _locked(rule_id))
    _write(work, "a.txt", text="writable again")
    assert _wait(lambda: any(e["operation"] == "UNLOCK" and "automatically" in e["reason"] for e in _lock_events(work)))


def test_a_locked_folder_that_was_swapped_is_not_reported_as_unlocked(folder):
    work, aside = os.path.join(folder, "work"), os.path.join(folder, "aside")
    rule_id = _rule(work)
    folder_lock.lock_now(rule_id, "tester")
    os.rename(work, aside)
    os.mkdir(work)
    with pytest.raises(LockError, match="no longer at this path"):
        folder_lock.unlock(rule_id, "tester")
    assert _locked(rule_id)
    os.rmdir(work)
    os.rename(aside, work)
    folder_lock.unlock(rule_id, "tester")


# ─── Folders that must never be locked ────────────────────────────────────────

def test_dangerous_folders_are_refused(folder, monkeypatch):
    for path, why in [
        (os.path.join(folder, "missing"), "does not exist"),
        (tempfile.mkdtemp(prefix="fg_unwatched_"), "inside the monitored folder"),
        ("", "enter a folder"), (None, "enter a folder"),
    ]:
        with pytest.raises(LockError, match=why):
            _rule(path)
    drive = os.path.splitdrive(folder)[0] + os.sep
    monkeypatch.setattr(monitor, "_watch_dir", drive)     # as if everything were watched
    system = os.environ["SystemRoot"] if config.IS_WINDOWS else "/etc"
    for path, why in [
        (drive, "home folder or a whole drive"), (config.HOME_DIR, "home folder"),
        (os.path.dirname(config.HOME_DIR), "home folder"), (system, "system folders"),
        (config.DATA_DIR, "own folders"), (os.path.dirname(config.DATA_DIR), "own folders"),
    ]:
        if os.path.splitdrive(path)[0].lower() == drive[:2].lower() or not config.IS_WINDOWS:
            with pytest.raises(LockError, match=why):
                _rule(path)


def test_overlapping_folders_are_refused(folder):
    _rule(os.path.join(folder, "work", "deep"))
    with pytest.raises(LockError, match="overlaps"):
        _rule(os.path.join(folder, "work"))


def test_folder_may_be_given_relative_to_the_watched_one(folder):
    rule_id = _rule(os.path.join("other", "..", "work"))
    assert db.get_folder_lock(rule_id)["folder"] == os.path.join(folder, "work")


# ─── API ──────────────────────────────────────────────────────────────────────

def test_api_defaults_to_dry_run_and_checks_values(folder, client):
    made = client.post("/api/locks", json={"folder": "work"}, headers=CSRF)
    assert made.status_code == 201
    rule = client.get("/api/locks").get_json()[0]
    assert rule["mode"] == "dry_run" and rule["threshold"] == 50 and rule["watched"] and not rule["locked"]
    assert "restore" not in rule
    url = f"/api/locks/{rule['id']}"
    for bad in ({"threshold": 1}, {"threshold": "9"}, {"threshold": True}, {"mode": "off"}, {"auto_unlock_minutes": -1}):
        assert client.put(url, json=bad, headers=CSRF).status_code == 400, bad
    assert client.post("/api/locks", json={"folder": "work"}, headers=CSRF).status_code == 409
    assert client.put("/api/locks/999999", json={}, headers=CSRF).status_code == 404
    assert client.delete(url, headers=CSRF).status_code == 200


def test_a_locked_folder_cannot_be_freed_by_changing_its_settings(folder, client):
    rule_id = _rule(os.path.join(folder, "work"))
    url = f"/api/locks/{rule_id}"
    assert client.post(url + "/lock", headers=CSRF).status_code == 200
    assert client.get("/api/stats").get_json()["locked_folders"] == 1
    assert client.delete(url, headers=CSRF).status_code == 409
    assert client.put(url, json={"mode": "dry_run"}, headers=CSRF).status_code == 409
    assert _locked(rule_id)


def test_unlocking_needs_an_administrator_and_their_password(folder, client, monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", True)
    password = "correct-horse-1"
    with db.get_write_db() as conn:
        conn.execute("DELETE FROM users")
    for role in ("admin", "analyst"):
        db.create_user(f"lock_{role}", auth.hash_password(password), role)
    work = os.path.join(folder, "work")
    rule_id = _rule(work)
    folder_lock.lock_now(rule_id, "tester")
    url = f"/api/locks/{rule_id}/unlock"
    try:
        assert client.post(url, json={"password": password}, headers=CSRF).status_code == 401      # signed out
        client.post("/api/auth/login", json={"username": "lock_analyst", "password": password}, headers=CSRF)
        assert client.post(url, json={"password": password}, headers=CSRF).status_code == 403      # analyst
        client.post("/api/auth/login", json={"username": "lock_admin", "password": password}, headers=CSRF)
        for body in ({}, {"password": "wrong"}, {"password": None}):
            assert client.post(url, json=body, headers=CSRF).status_code == 403, body
        _everything_is_blocked(work)
        assert client.post(url, json={"password": password}, headers=CSRF).status_code == 200
        _write(work, "a.txt", text="writable again")
        entry = next(a for a in db.get_policy_audit_logs() if a["action"] == "FOLDER_UNLOCK")
        assert entry["user"] == "lock_admin" and entry["target"] == work

        folder_lock.lock_now(rule_id, "tester")
        codes = [client.post(url, json={"password": "guess"}, headers=CSRF).status_code for _ in range(6)]
        assert codes[-1] == 429
        assert client.post(url, json={"password": password}, headers=CSRF).status_code == 429
        assert _locked(rule_id)
    finally:
        with db.get_write_db() as conn:
            conn.execute("DELETE FROM users")


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
