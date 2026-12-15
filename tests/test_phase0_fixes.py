"""
Regression tests for the Phase 0 hardening fixes.
Each test pins down a bug that existed before, so it cannot silently return.
"""
import os
import time
import tempfile

import pytest

import config
from database import db
from core import policy_engine, process_attribution, incident_manager, monitor, event_correlator
from core.security import csrf_token
from app import app as flask_app


@pytest.fixture(autouse=True)
def _db():
    db.init_db()
    policy_engine.refresh_rules_from_db()
    yield


@pytest.fixture
def client():
    flask_app.config["TESTING"] = True
    return flask_app.test_client()


AUTH = {"X-CSRF-Token": csrf_token()}


# ─── Policy engine ────────────────────────────────────────────────────────────

def test_rule_ids_are_explicit_and_unique():
    ids = [rid for rid, _ in policy_engine.ALL_RULES]
    assert len(ids) == len(set(ids)) == 10
    for rid, fn in policy_engine.ALL_RULES:
        assert fn.rule_id == rid


def test_rule_id_does_not_depend_on_docstring():
    _, fn = next(r for r in policy_engine.ALL_RULES if r[0] == "SENSITIVE_EXT")
    original = fn.__doc__
    try:
        fn.__doc__ = "Edited docstring without a colon prefix"
        ev = policy_engine.evaluate_event({"file_path": "/tmp/server.pem", "operation": "MODIFY"})
        assert ev["rule_id"] == "SENSITIVE_EXT"
    finally:
        fn.__doc__ = original


def test_windows_synthetic_666_is_not_flagged(monkeypatch):
    monkeypatch.setattr(config, "POSIX_PERMISSIONS", False)
    ev = policy_engine.rule_permission_drift({"file_path": "C:/x.txt", "perm_octal": "666"})
    assert ev is None


@pytest.mark.parametrize("octal,flagged", [
    ("644", False), ("600", False), ("755", False), ("664", False),
    ("666", True), ("777", True), ("602", True), ("1777", True), ("", False), ("bogus", False),
])
def test_world_writable_bit_on_posix(monkeypatch, octal, flagged):
    monkeypatch.setattr(config, "POSIX_PERMISSIONS", True)
    result = policy_engine.rule_permission_drift({"file_path": "/x", "perm_octal": octal})
    assert (result is not None) == flagged


# ─── Repeated-access tracker ──────────────────────────────────────────────────

def test_access_tracker_counts_and_forgets(monkeypatch):
    process_attribution.reset_access()
    p = os.path.abspath("/tmp/fg_counter.txt")
    assert process_attribution.record_access(p, count=3) == 3
    assert process_attribution.record_access(p) == 4

    # Jump 61 s into the future: old entries leave the window
    real_time = time.time
    monkeypatch.setattr(process_attribution.time, "time", lambda: real_time() + 61)
    assert process_attribution.record_access(p) == 1


def test_access_tracker_memory_is_bounded(monkeypatch):
    process_attribution.reset_access()
    for i in range(500):
        process_attribution.record_access(f"/tmp/one_off_{i}")
    real_time = time.time
    monkeypatch.setattr(process_attribution.time, "time", lambda: real_time() + 120)
    for i in range(process_attribution._SWEEP_EVERY):
        process_attribution.record_access("/tmp/hot_file")
    assert process_attribution.tracked_path_count() == 1


# ─── Incidents ────────────────────────────────────────────────────────────────

def _suspicious_event(path, process_name, rule="SENSITIVE_EXT", pid=None):
    ev = {
        "timestamp": time.time(), "file_path": path, "operation": "MODIFY",
        "process_name": process_name, "pid": pid, "username": "tester",
        "status": "SUSPICIOUS", "severity": "HIGH", "rule_id": rule, "reason": "test",
    }
    ev["id"] = db.insert_event(ev)
    return ev


def test_incident_groups_by_same_process_across_files():
    proc = f"evil_proc_{time.time_ns()}"
    a = incident_manager.process_event_for_incidents(_suspicious_event(f"/tmp/a_{proc}.key", proc, pid=987654))
    b = incident_manager.process_event_for_incidents(_suspicious_event(f"/tmp/b_{proc}.key", proc, pid=987654))
    assert a and a == b


def test_unattributed_events_are_not_grouped_together():
    tag = time.time_ns()
    a = incident_manager.process_event_for_incidents(_suspicious_event(f"/tmp/u1_{tag}.key", "unattributed"))
    b = incident_manager.process_event_for_incidents(_suspicious_event(f"/tmp/u2_{tag}.key", "unattributed"))
    assert a and b and a != b


def test_incident_ids_are_unique():
    ids = {incident_manager._generate_incident_id() for _ in range(2000)}
    assert len(ids) == 2000


# ─── Monitor ──────────────────────────────────────────────────────────────────

def _wait_for_event(fragment, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        monitor.drain(timeout=0.5)
        if any(fragment in e["file_path"] for e in db.get_events(limit=200)):
            return True
        time.sleep(0.1)
    return False


def test_changing_watch_dir_actually_moves_the_watch():
    dir_a = tempfile.mkdtemp(prefix="fg_watch_a_")
    dir_b = tempfile.mkdtemp(prefix="fg_watch_b_")
    try:
        monitor.start_monitoring(dir_a)
        monitor.start_monitoring(dir_b)
        assert monitor.get_watch_dir() == os.path.abspath(dir_b)
        time.sleep(0.3)

        tag = str(time.time_ns())
        with open(os.path.join(dir_b, f"in_b_{tag}.txt"), "w") as fh:
            fh.write("b")
        with open(os.path.join(dir_a, f"in_a_{tag}.txt"), "w") as fh:
            fh.write("a")

        assert _wait_for_event(f"in_b_{tag}")
        assert not any(f"in_a_{tag}" in e["file_path"] for e in db.get_events(limit=200))
    finally:
        monitor.stop_monitoring()


def test_monitor_can_restart_after_stop():
    d = tempfile.mkdtemp(prefix="fg_restart_")
    try:
        monitor.start_monitoring(d)
        monitor.stop_monitoring()
        monitor.start_monitoring(d)
        time.sleep(0.3)
        tag = str(time.time_ns())
        with open(os.path.join(d, f"after_restart_{tag}.txt"), "w") as fh:
            fh.write("x")
        assert _wait_for_event(f"after_restart_{tag}")
    finally:
        monitor.stop_monitoring()


def test_events_per_second_decays_when_idle(monkeypatch):
    with monitor._perf_lock:
        monitor._perf_event_times.clear()
        monitor._perf_event_times.extend([time.monotonic()] * 10)
    assert monitor.events_per_second() > 0
    real = time.monotonic
    monkeypatch.setattr(monitor.time, "monotonic", lambda: real() + monitor._EPS_WINDOW + 1)
    assert monitor.events_per_second() == 0


def test_correlator_uses_constant_threads():
    import threading
    before = threading.active_count()
    for i in range(300):
        event_correlator.submit({"file_path": f"/tmp/burst_{i}", "operation": "MODIFY"}, lambda ev: None)
    assert threading.active_count() - before <= 1
    event_correlator.flush_all()


# ─── HTTP security ────────────────────────────────────────────────────────────

def test_state_change_without_csrf_token_is_rejected(client):
    r = client.post("/api/monitor/stop")
    assert r.status_code == 403


def test_state_change_with_csrf_token_is_accepted(client):
    r = client.put("/api/rules/SENSITIVE_EXT", json={"enabled": 1}, headers=AUTH)
    assert r.status_code == 200


def test_cross_origin_request_is_rejected_even_with_token(client):
    r = client.post("/api/fim/scan", headers={**AUTH, "Origin": "https://evil.example"})
    assert r.status_code == 403


def test_dns_rebinding_host_is_rejected(client):
    r = client.get("/api/stats", headers={"Host": "attacker.example:5000"})
    assert r.status_code == 403


def test_reads_still_work_without_token(client):
    assert client.get("/api/stats").status_code == 200


def test_csrf_token_is_rendered_into_pages(client):
    html = client.get("/").get_data(as_text=True)
    assert csrf_token() in html


def test_file_info_outside_monitored_dirs_is_rejected(client):
    outside = os.path.expanduser("~")
    r = client.get("/api/file/info", query_string={"path": outside})
    assert r.status_code == 400


def test_directory_scan_traversal_is_rejected(client):
    watch = monitor.get_watch_dir() or config.DEFAULT_WATCH_DIR
    db.add_monitored_path(watch)
    r = client.get("/api/directory/scan", query_string={"path": os.path.join(watch, "..", "..")})
    assert r.status_code == 400


@pytest.mark.parametrize("query", ["limit=abc", "limit=-1", "limit=999999"])
def test_bad_pagination_returns_400(client, query):
    assert client.get(f"/api/events?{query}").status_code == 400


def test_benchmark_size_is_capped(client):
    r = client.post("/api/benchmark/run", json={"num_events": 10_000_000}, headers=AUTH)
    assert r.status_code == 400


def test_invalid_incident_status_is_rejected(client):
    r = client.put("/api/incidents/INC-x/status", json={"status": "<script>"}, headers=AUTH)
    assert r.status_code == 400


def test_unknown_policy_keys_are_rejected(client):
    r = client.post("/api/policy/config", json={"evil": 1}, headers=AUTH)
    assert r.status_code == 400


def test_secret_key_is_not_the_old_hardcoded_value():
    assert config.SECRET_KEY != "fileguardian-os-project-2024"
    assert len(config.SECRET_KEY) >= 32
