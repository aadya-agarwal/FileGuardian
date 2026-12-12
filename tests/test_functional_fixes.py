"""
Regression tests for functional bugs found by exercising the running app:
  1. /file-detail showed metadata of files outside the monitored folders
  2. changes to protected files were not flagged unless an approved-process list was set
  3. events with no known process named FileGuardian's own account as the user
  4. the per-rule threshold was ignored (and setting it re-enabled a disabled rule)
"""
import os
import tempfile
import time

import pytest

import config
from app import app as flask_app
from core import monitor, policy_engine, process_attribution
from core.security import csrf_token
from database import db

AUTH = {"X-CSRF-Token": csrf_token()}


@pytest.fixture(autouse=True)
def _restore_policy(monkeypatch):
    """Policy settings live in the shared test database: put them back afterwards."""
    db.init_db()
    for attr in ("REPEATED_ACCESS_THRESHOLD", "PROTECTED_FILES", "PROTECTED_EXTENSIONS",
                 "APPROVED_PROCESSES", "UNAUTHORIZED_USERS"):
        monkeypatch.setattr(config, attr, getattr(config, attr))
    with db.get_read_db() as conn:
        saved = {t: [tuple(r) for r in conn.execute(f"SELECT * FROM {t}")] for t in ("policy_config", "policy_rules")}
    yield
    with db.get_write_db() as conn:
        for table, rows in saved.items():
            conn.execute(f"DELETE FROM {table}")
            conn.executemany(f"INSERT INTO {table} VALUES ({','.join('?' * len(rows[0]))})", rows)
    policy_engine.refresh_rules_from_db()


@pytest.fixture
def client():
    flask_app.config["TESTING"] = True
    return flask_app.test_client()


# ─── 1. File detail page stays inside the monitored folders ───────────────────

def _detail(client, path):
    return client.get("/file-detail", query_string={"path": path})


def test_file_detail_refuses_paths_outside_monitored_folders(client):
    outside_dir = tempfile.mkdtemp(prefix="fg_outside_")
    secret = os.path.join(outside_dir, "secret.txt")
    with open(secret, "w") as fh:
        fh.write("x" * 98765)                         # a size that is easy to spot in the page
    r = _detail(client, secret)
    assert r.status_code == 403
    html = r.get_data(as_text=True)
    assert "98765" not in html and "Full Permissions" not in html
    assert "outside the monitored folders" in html


def test_file_detail_does_not_reveal_whether_an_outside_file_exists(client):
    missing = os.path.join(tempfile.mkdtemp(prefix="fg_outside_"), "missing.txt")
    assert _detail(client, missing).status_code == 403     # same answer as for an existing file


def test_file_detail_still_works_for_monitored_files(client):
    root = tempfile.mkdtemp(prefix="fg_inside_")
    db.add_monitored_path(root)
    path = os.path.join(root, "ok.txt")
    with open(path, "w") as fh:
        fh.write("x" * 45678)
    r = _detail(client, path)
    assert r.status_code == 200 and "45678" in r.get_data(as_text=True)


def test_file_detail_refuses_traversal_out_of_a_monitored_folder(client):
    root = tempfile.mkdtemp(prefix="fg_inside_")
    db.add_monitored_path(root)
    assert _detail(client, os.path.join(root, "..", "..", "anything")).status_code == 403


# ─── 2. Protected files ───────────────────────────────────────────────────────

PROTECTED = os.path.abspath("/srv/payroll.csv")


def _protected_result(op, process="unattributed"):
    config.PROTECTED_FILES = [PROTECTED]
    return policy_engine.rule_protected_modify({"operation": op, "file_path": PROTECTED, "process_name": process})


@pytest.mark.parametrize("op", ["MODIFY", "CREATE", "RENAME"])   # RENAME: editors save by renaming over the file
def test_protected_file_changes_are_flagged_by_default(op):
    config.APPROVED_PROCESSES = []
    severity, reason, rule_id = _protected_result(op)
    assert severity == "HIGH" and rule_id == "PROTECTED_MODIFY" and PROTECTED in reason


def test_approved_process_may_change_a_protected_file():
    config.APPROVED_PROCESSES = ["payroll-app"]
    assert _protected_result("MODIFY", "payroll-app") is None


def test_unidentified_process_is_not_assumed_to_be_approved():
    config.APPROVED_PROCESSES = ["payroll-app"]
    _, reason, _ = _protected_result("MODIFY", "unattributed")
    assert "could not be identified" in reason


def test_unprotected_files_are_not_affected():
    config.PROTECTED_FILES = [PROTECTED]
    config.APPROVED_PROCESSES = []
    assert policy_engine.rule_protected_modify({"operation": "MODIFY", "file_path": "/srv/other.csv"}) is None


# ─── 3. Unknown users are recorded as unknown ─────────────────────────────────

def test_unknown_process_means_unknown_user():
    info = process_attribution.get_process_info(None)
    assert info["username"] == "unknown" and info["uid"] == -1


def test_unattributed_event_does_not_name_our_own_account(monkeypatch):
    monkeypatch.setattr(monitor, "_linux_find_pid_for_file", lambda path: None)
    monkeypatch.setattr(monitor, "_windows_find_pid_for_file", lambda path: None)
    ev = monitor._build_event(time.time(), os.path.abspath("/tmp/whoever.txt"), "DELETE")
    assert ev["process_name"] == "unattributed"
    assert ev["username"] == "unknown" and ev["uid"] == -1


# ─── 4. One repeated-change threshold, wherever it is set ─────────────────────

def _rule():
    return next(r for r in db.get_policy_rules() if r["rule_id"] == "REPEATED_ACCESS")


def test_rule_threshold_button_takes_effect(client):
    r = client.put("/api/rules/REPEATED_ACCESS", json={"threshold": 50}, headers=AUTH)
    assert r.status_code == 200
    assert config.REPEATED_ACCESS_THRESHOLD == 50
    assert int(db.get_policy_config()["repeated_access_threshold"]) == 50


def test_settings_threshold_updates_the_rule_too(client):
    client.post("/api/settings", json={"repeated_access_threshold": 33}, headers=AUTH)
    assert config.REPEATED_ACCESS_THRESHOLD == 33 and _rule()["threshold"] == 33


def test_setting_a_threshold_does_not_re_enable_a_disabled_rule(client):
    client.put("/api/rules/REPEATED_ACCESS", json={"enabled": 0}, headers=AUTH)
    client.put("/api/rules/REPEATED_ACCESS", json={"threshold": 20}, headers=AUTH)
    assert _rule()["enabled"] == 0 and _rule()["threshold"] == 20


def test_empty_rule_update_is_rejected(client):
    assert client.put("/api/rules/REPEATED_ACCESS", json={}, headers=AUTH).status_code == 400


def test_existing_install_with_disagreeing_thresholds_is_reconciled():
    with db.get_write_db() as conn:                    # the state older versions could end up in
        conn.execute("UPDATE policy_rules SET threshold=50 WHERE rule_id='REPEATED_ACCESS'")
        conn.execute("UPDATE policy_config SET value='12' WHERE key='repeated_access_threshold'")
    db.init_db()
    assert _rule()["threshold"] == 12                  # the value that was actually in force
