"""
Tests for the public demo: read-only enforcement, health endpoint, the scripted
scenario (driven through the real monitoring pipeline) and database pruning.
"""
import os
import time
import tempfile

import pytest

import config
from database import db
from core import demo, monitor, policy_engine
from core.security import csrf_token
from app import app as flask_app

AUTH = {"X-CSRF-Token": csrf_token()}


@pytest.fixture(autouse=True)
def _db():
    db.init_db()
    policy_engine.refresh_rules_from_db()


@pytest.fixture
def client():
    flask_app.config["TESTING"] = True
    return flask_app.test_client()


@pytest.fixture
def demo_on(monkeypatch):
    monkeypatch.setattr(config, "DEMO_MODE", True)


# ─── Read-only enforcement ────────────────────────────────────────────────────

def test_demo_rejects_changes_even_with_valid_token(client, demo_on):
    r = client.post("/api/monitor/stop", headers=AUTH)
    assert r.status_code == 403
    assert "read-only" in r.get_json()["error"]
    assert client.put("/api/rules/SENSITIVE_EXT", json={"enabled": 0}, headers=AUTH).status_code == 403


@pytest.mark.parametrize("path", ["/api/env", "/api/process/1"])
def test_demo_hides_host_details(client, demo_on, path):
    assert client.get(path).status_code == 403


def test_demo_still_serves_reads_and_pages(client, demo_on):
    assert client.get("/api/stats").status_code == 200
    html = client.get("/").get_data(as_text=True)
    assert "Live demo" in html and config.REPO_URL in html


def test_banner_absent_outside_demo(client):
    assert "Live demo" not in client.get("/").get_data(as_text=True)


def test_healthz_works_with_internal_host(client):
    r = client.get("/healthz", headers={"Host": "10.0.0.7:5000"})
    assert r.status_code == 200 and r.get_data(as_text=True) == "ok"


def test_render_hostname_is_allowed(monkeypatch):
    import importlib
    monkeypatch.setenv("RENDER_EXTERNAL_HOSTNAME", "fileguardian-demo.onrender.com")
    reloaded = importlib.reload(config)
    try:
        assert "fileguardian-demo.onrender.com" in reloaded.ALLOWED_HOSTS
    finally:
        monkeypatch.delenv("RENDER_EXTERNAL_HOSTNAME")
        importlib.reload(config)


# ─── Scenario through the real pipeline ───────────────────────────────────────

def _rules_seen_since(event_id: int) -> set:
    return {e["rule_id"] for e in db.get_events(limit=500) if e["id"] > event_id and e["rule_id"]}


def test_scenario_triggers_every_detection(monkeypatch):
    monkeypatch.setattr(config, "PROTECTED_FILES", list(config.PROTECTED_FILES))
    root = tempfile.mkdtemp(prefix="fg_demo_test_")
    last = max([e["id"] for e in db.get_events(limit=1)] or [0])
    try:
        paths = demo.prepare_sandbox(root)
        monitor.start_monitoring(root)
        time.sleep(0.3)
        for _desc, action in demo._scenario(paths):
            action()
            time.sleep(0.35)          # longer than the 150 ms dedup window
        monitor.drain(timeout=5)
        rules = _rules_seen_since(last)
    finally:
        monitor.stop_monitoring()

    expected = {"FIM_HASH_MISMATCH", "SENSITIVE_EXT", "REPEATED_ACCESS", "PROTECTED_DELETE"}
    if config.POSIX_PERMISSIONS:
        expected.add("PERMISSION_DRIFT")
    assert expected <= rules, f"missing: {expected - rules}"


def test_folder_modify_events_are_ignored():
    root = tempfile.mkdtemp(prefix="fg_dirmod_")
    sub = os.path.join(root, "sub")
    os.makedirs(sub)
    try:
        monitor.start_monitoring(root)
        time.sleep(0.3)
        for i in range(3):
            with open(os.path.join(sub, "f.txt"), "a") as fh:
                fh.write(str(i))
            time.sleep(0.2)
        monitor.drain(timeout=5)
    finally:
        monitor.stop_monitoring()
    paths = {e["file_path"] for e in db.get_events(limit=200) if e["file_path"].startswith(root)}
    assert os.path.join(sub, "f.txt") in paths
    assert not any(e["file_path"] == sub and e["operation"] == "MODIFY" for e in db.get_events(limit=200))


# ─── Pruning ──────────────────────────────────────────────────────────────────

def test_prune_keeps_newest_events_and_drops_orphan_incidents():
    for i in range(30):
        db.insert_event({"timestamp": time.time(), "file_path": f"/tmp/prune_{i}", "operation": "MODIFY"})
    old = db.insert_event({"timestamp": time.time(), "file_path": "/tmp/prune_old", "operation": "MODIFY"})
    db.create_incident({"incident_id": "INC-PRUNE-TEST", "title": "t", "severity": "LOW", "status": "OPEN",
                        "created_at": time.time(), "updated_at": time.time(), "primary_entity": "/tmp/prune_old",
                        "grouping_criteria": "test", "event_count": 1, "summary": "t"})
    db.link_event_to_incident("INC-PRUNE-TEST", old)
    for i in range(10):
        db.insert_event({"timestamp": time.time(), "file_path": f"/tmp/prune_new_{i}", "operation": "MODIFY"})

    db.prune_old_data(keep_events=10)

    remaining = db.get_events(limit=1000)
    assert len(remaining) == 10
    assert all("prune_new_" in e["file_path"] for e in remaining)
    assert db.get_incident_detail("INC-PRUNE-TEST") is None
