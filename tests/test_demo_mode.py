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


# ─── Visitor attack simulator ─────────────────────────────────────────────────

from core import ratelimit                                  # noqa: E402
from routes import api as api_routes                        # noqa: E402


@pytest.fixture
def limiters():
    api_routes.ATTACKS_PER_CLIENT.reset()
    api_routes.ATTACKS_GLOBAL.reset()
    yield
    api_routes.ATTACKS_PER_CLIENT.reset()
    api_routes.ATTACKS_GLOBAL.reset()


@pytest.fixture
def sandbox(monkeypatch):
    """A prepared demo sandbox (without the self-playing loop), monitored for real."""
    monkeypatch.setattr(config, "PROTECTED_FILES", list(config.PROTECTED_FILES))
    monkeypatch.setattr(demo, "CLEANUP_DELAY", 0.5)
    root = tempfile.mkdtemp(prefix="fg_attack_test_")
    paths = demo.prepare_sandbox(root)
    monitor.start_monitoring(root)
    time.sleep(0.3)
    yield paths
    monitor.stop_monitoring()
    demo._state.update(paths=None, actions=None)


def test_attack_catalogue_hidden_outside_demo(client):
    assert client.get("/api/demo/attacks").get_json() == {"enabled": False, "attacks": []}
    r = client.post("/api/demo/simulate/drop_key", headers=AUTH)
    assert r.status_code == 404


def test_attack_catalogue_exposes_no_paths(client, demo_on):
    data = client.get("/api/demo/attacks").get_json()
    assert data["enabled"] is True
    ids = {a["id"] for a in data["attacks"]}
    assert {"tamper_config", "drop_key", "delete_payroll", "burst_access"} <= ids
    assert ("world_writable" in ids) == config.POSIX_PERMISSIONS
    for a in data["attacks"]:
        assert set(a) == {"id", "label", "detail", "rule"}


def test_simulate_still_requires_csrf_token(client, demo_on, limiters):
    assert client.post("/api/demo/simulate/drop_key").status_code == 403


def test_simulate_rejects_cross_origin(client, demo_on, limiters):
    r = client.post("/api/demo/simulate/drop_key", headers={**AUTH, "Origin": "https://evil.example"})
    assert r.status_code == 403


def test_simulate_only_via_post(client, demo_on):
    assert client.get("/api/demo/simulate/drop_key").status_code == 405


def test_unknown_attack_is_rejected(client, demo_on, limiters):
    assert client.post("/api/demo/simulate/rm_rf_root", headers=AUTH).status_code == 404


def test_attack_without_running_sandbox_is_a_clean_error(client, demo_on, limiters):
    demo._state.update(paths=None, actions=None)
    r = client.post("/api/demo/simulate/drop_key", headers=AUTH)
    assert r.status_code == 409


def test_attack_is_detected_by_real_pipeline_and_cleaned_up(client, demo_on, limiters, sandbox):
    with open(sandbox["conf"], encoding="utf-8") as fh:
        original = fh.read()

    r = client.post("/api/demo/simulate/tamper_config", headers=AUTH)
    assert r.status_code == 200
    run = r.get_json()
    assert run["rule"] == "FIM_HASH_MISMATCH" and run["file_path"] == sandbox["conf"]

    deadline = time.time() + 20
    hit = None
    while time.time() < deadline and not hit:
        monitor.drain(timeout=0.5)
        alerts = client.get("/api/alerts?limit=50&rule_id=FIM_HASH_MISMATCH").get_json()
        hit = next((a for a in alerts if a["file_path"] == run["file_path"]
                    and a["timestamp"] >= run["started_at"] - 0.5), None)
    assert hit, "tampering was not detected"
    assert hit["severity"] == "CRITICAL"

    time.sleep(demo.CLEANUP_DELAY + 0.5)        # automatic undo
    with open(sandbox["conf"], encoding="utf-8") as fh:
        assert fh.read() == original


def test_ransomware_attack_is_detected_and_undone(client, demo_on, limiters, sandbox, monkeypatch):
    monkeypatch.setattr(demo, "CLEANUP_DELAY", 5.0)        # as in the real demo: time to look before it is undone
    run = client.post("/api/demo/simulate/ransomware", headers=AUTH).get_json()
    deadline, hit = time.time() + 20, None
    while time.time() < deadline and not hit:
        monitor.drain(timeout=0.5)
        hit = next((a for a in client.get("/api/alerts?limit=50&rule_id=MASS_ENCRYPTION").get_json()
                    if a["file_path"] == run["file_path"] and a["timestamp"] >= run["started_at"] - 0.5), None)
    assert hit and hit["severity"] == "CRITICAL"
    time.sleep(demo.CLEANUP_DELAY + 1)
    with open(run["file_path"], encoding="utf-8") as fh:
        assert fh.read().startswith("customer,region,balance")


def test_per_visitor_rate_limit(client, demo_on, limiters, sandbox):
    codes = [client.post("/api/demo/simulate/drop_key", headers=AUTH).status_code for _ in range(7)]
    assert codes[:6] == [200] * 6
    assert codes[6] == 429
    r = client.post("/api/demo/simulate/drop_key", headers=AUTH)
    assert r.status_code == 429 and int(r.headers["Retry-After"]) >= 1


def test_visitors_are_limited_separately_but_globally_capped(client, demo_on, limiters, sandbox, monkeypatch):
    monkeypatch.setattr(api_routes.ATTACKS_GLOBAL, "limit", 8)
    statuses = []
    for i in range(10):
        hdr = {**AUTH, "X-Forwarded-For": f"203.0.113.{i}"}
        statuses.append(client.post("/api/demo/simulate/drop_key", headers=hdr).status_code)
    assert statuses.count(200) == 8 and statuses.count(429) == 2


def test_client_id_uses_proxy_observed_address(demo_on):
    with flask_app.test_request_context(headers={"X-Forwarded-For": "6.6.6.6, 198.51.100.7"}):
        assert ratelimit.client_id() == "198.51.100.7"   # left-most entry is client-supplied


def test_sliding_window_expires(monkeypatch):
    lim = ratelimit.SlidingWindowLimiter(limit=2, window_secs=10)
    now = [1000.0]
    monkeypatch.setattr(ratelimit.time, "monotonic", lambda: now[0])
    assert lim.hit("a")[0] and lim.hit("a")[0]
    allowed, retry = lim.hit("a")
    assert not allowed and 0 < retry <= 10
    now[0] += 10.1
    assert lim.hit("a")[0]


def test_live_page_escapes_event_fields(client, demo_on):
    html = client.get("/live").get_data(as_text=True)
    # esc() itself lives in static/js/main.js (loaded on every page); see tests/test_xss.py
    assert "js/main.js" in html and "${esc(fname)}" in html and "attack-grid" in html


def test_deleting_the_protected_file_works_even_if_it_is_already_gone(client, demo_on, limiters, sandbox):
    """The scenario deletes it too: for a third of each loop a visitor's attack did nothing."""
    os.remove(demo._state["paths"]["payroll"])
    time.sleep(0.5)
    monitor.drain(timeout=2)
    run = client.post("/api/demo/simulate/delete_payroll", headers=AUTH).get_json()
    deadline = time.time() + 20
    caught = False
    while time.time() < deadline and not caught:
        monitor.drain(timeout=0.5)
        caught = any(a["file_path"] == run["file_path"] and a["rule_id"] == "PROTECTED_DELETE"
                     and a["timestamp"] >= run["started_at"] for a in db.get_events(limit=50))
    assert caught
