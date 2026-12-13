"""
Tamper-evident history, tested by attacking it. The attacker here may do anything to the
database file, knows this source code, and can recalculate every hash.
"""
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import threading

import pytest

import config
from app import app as flask_app
from core import auth, log_integrity, monitor
from core.security import csrf_token
from database import db, seal

CSRF = {"X-CSRF-Token": csrf_token()}


@pytest.fixture
def history(tmp_path, monkeypatch):
    """A fresh installation with some history of every kind."""
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "fileguardian.db"))
    monkeypatch.setattr(log_integrity, "_last", None)
    monkeypatch.setattr(log_integrity, "_alerted", set())
    db.init_db()
    for i in range(10):
        db.insert_event({"timestamp": 1000.5 + i, "file_path": f"/data/f{i}.txt", "operation": "MODIFY"})
    db.add_policy_audit_log("RULE_UPDATE", "SENSITIVE_EXT", "", "enabled=0", user="mallory")
    db.acknowledge_event(3, "alice", "RESOLVED", "checked")
    db.upsert_fim_baseline({"file_path": "/data/app.conf", "sha256": "a" * 64})
    return tmp_path


def _sql(statement, *args):
    """What an attacker does: straight to the database file, past FileGuardian."""
    conn = sqlite3.connect(config.DB_PATH)
    conn.execute(statement, args)
    conn.commit()
    conn.close()


def _problems(key=None):
    result = db.check_seals(seal.parse_key(key) if key else None)
    assert result["ok"] == (not result["problems"])
    return [p["text"] for p in result["problems"]]


def _recalculate_chain(from_seq=1):
    """The clever attacker: make all hashes fit again. They do not have the old keys, so they sign with a guess."""
    conn = sqlite3.connect(config.DB_PATH)
    prev = conn.execute("SELECT hash FROM seal_log WHERE seq=?", (from_seq - 1,)).fetchone()
    prev = prev[0] if prev else seal.FIRST_HASH
    for seq, ts, kind, ref, digest, key_id in conn.execute(
            "SELECT seq, timestamp, kind, ref, digest, key_id FROM seal_log WHERE seq >= ? ORDER BY seq", (from_seq,)).fetchall():
        new = seal._entry_hash(seq, ts, kind, ref, digest, key_id, prev)
        conn.execute("UPDATE seal_log SET prev_hash=?, hash=?, mac=? WHERE seq=?",
                     (prev, new, seal._sign(secrets.token_bytes(32), new), seq))
        prev = new
    conn.commit()
    conn.close()


def _rewrite_event(event_id, path):
    """Change an event and its fingerprint in the log."""
    _sql("UPDATE events SET file_path=? WHERE id=?", path, event_id)
    conn = sqlite3.connect(config.DB_PATH)
    table, columns = seal.RECORDS["event"]
    digest = seal._digest(conn.execute(f"SELECT {columns} FROM {table} WHERE id=?", (event_id,)).fetchone())
    conn.close()
    _sql("UPDATE seal_log SET digest=? WHERE kind='event' AND ref=?", digest, str(event_id))


# ─── Untouched history ────────────────────────────────────────────────────────

def test_untouched_history_is_fine(history):
    key = db.create_verification_key()
    db.insert_event({"file_path": "/data/later.txt", "operation": "CREATE"})
    db.acknowledge_event(4, "bob", "ACKNOWLEDGED")                      # triage updates the event row: allowed
    db.upsert_fim_baseline({"file_path": "/data/app.conf", "sha256": "b" * 64})
    db.delete_fim_baseline("/data/app.conf")
    db.set_policy_config("approved_processes", ["vim"], user="alice")
    assert _problems() == [] and _problems(key) == []
    assert db.check_seals(seal.parse_key(key))["signatures_checked"] == 6


def test_odd_values_survive_the_round_trip(history):
    db.insert_event({"timestamp": 1.1, "file_path": "/data/naïve 📄 \"quoted\"\n.txt", "operation": "CREATE",
                     "pid": "12", "latency_ms": 0.1 + 0.2, "file_size": 2 ** 40})
    db.insert_events_batch([{"file_path": "/a", "operation": "CREATE"}, {"file_path": "/b", "operation": "DELETE"}])
    assert _problems() == []


def test_a_failed_write_leaves_neither_record_nor_entry(history, monkeypatch):
    before = db.check_seals()["entries"]
    monkeypatch.setattr(seal.Sealer, "record", lambda *a: 1 / 0)
    assert db.insert_event({"file_path": "/data/x", "operation": "CREATE"}) == -1
    monkeypatch.undo()
    monkeypatch.setattr(config, "DB_PATH", str(history / "fileguardian.db"))
    assert db.check_seals()["entries"] == before and _problems() == []
    assert not [e for e in db.get_events() if e["file_path"] == "/data/x"]


def test_many_threads_and_a_second_process(history):
    code = ("import os,sys; sys.path.insert(0, os.getcwd())\nfrom database import db\n"
            "for i in range(40): assert db.insert_event({'file_path': f'/other/{i}', 'operation': 'CREATE'}) > 0")
    env = {**os.environ, "FILEGUARDIAN_DATA_DIR": str(history)}
    other = subprocess.Popen([sys.executable, "-c", code], env=env, cwd=config.BASE_DIR)
    key = db.create_verification_key()

    def work(n):
        for i in range(20):
            db.insert_event({"file_path": f"/t{n}/{i}", "operation": "CREATE"})
    threads = [threading.Thread(target=work, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    while other.poll() is None:
        assert _problems(key) == []                   # checking while others write
    for t in threads:
        t.join()
    assert other.returncode == 0
    assert _problems(key) == [] and db.get_event_stats()["total"] == 10 + 40 + 80


def test_crash_before_the_key_was_saved(history, monkeypatch):
    key = db.create_verification_key()
    monkeypatch.setattr(seal.Sealer, "finish", lambda self: None)
    db.insert_event({"file_path": "/data/x", "operation": "CREATE"})
    monkeypatch.undo()
    monkeypatch.setattr(config, "DB_PATH", str(history / "fileguardian.db"))
    db.insert_event({"file_path": "/data/y", "operation": "CREATE"})
    assert _problems(key) == []


def test_history_from_before_the_log_is_sealed_on_upgrade(history):
    _sql("DROP TABLE seal_log")
    os.remove(history / ".seal_key")
    db.init_db()
    db.insert_event({"file_path": "/data/new.txt", "operation": "CREATE"})
    assert _problems() == []
    _sql("UPDATE events SET file_path='/data/innocent.txt' WHERE id=2")
    assert len(_problems()) == 1 and "before the log began" in _problems()[0]


# ─── The simple attacker ──────────────────────────────────────────────────────

@pytest.mark.parametrize("attack, expected", [
    ("UPDATE events SET file_path='/data/innocent.txt' WHERE id=5", "Event 5 was changed"),
    ("UPDATE events SET status='NORMAL', timestamp=timestamp+0.0001 WHERE id=5", "Event 5 was changed"),
    ("DELETE FROM events WHERE id BETWEEN 4 AND 6", "Deleted: 3 events (4 to 6)"),
    ("DELETE FROM events", "Deleted: 10 events (1 to 10)"),
    ("INSERT INTO events (timestamp, file_path, operation) VALUES (1, '/framed', 'DELETE')", "without FileGuardian: event 11"),
    ("UPDATE policy_audit_trail SET user='alice'", "Audit record 1 was changed"),
    ("DELETE FROM policy_audit_trail", "Deleted: audit record 1"),
    ("UPDATE alert_acknowledgements SET user='nobody'", "Triage record 1 was changed"),
    ("UPDATE fim_baseline SET sha256='" + "e" * 64 + "'", "baseline of /data/app.conf was changed"),
    ("DELETE FROM fim_baseline", "baseline of /data/app.conf was removed"),
    ("INSERT INTO fim_baseline (file_path, sha256) VALUES ('/data/evil', 'x')", "baseline of /data/evil was added"),
    ("UPDATE seal_log SET digest='0' WHERE seq=4", "The log itself was edited: entry 4"),
    ("UPDATE seal_log SET ref='not a number' WHERE seq=4", "The log itself was edited: entry 4"),
    ("DELETE FROM seal_log WHERE seq=4", "Missing from the log: entry 4"),
    ("DELETE FROM seal_log WHERE seq < 4", "beginning of the log is missing"),
    ("DELETE FROM seal_log WHERE seq > 8", "Missing from the end of the log"),
])
def test_direct_edits_are_found(history, attack, expected):
    assert _problems() == []
    _sql(attack)
    assert any(expected in p for p in _problems()), _problems()


def test_cutting_off_the_end_stays_visible_after_new_events(history):
    last = db.check_seals()["entries"]
    _sql("DELETE FROM events WHERE id=10")
    _sql("DELETE FROM seal_log WHERE seq >= (SELECT seq FROM seal_log WHERE kind='event' AND ref='10')")
    for i in range(20):
        db.insert_event({"file_path": f"/data/{i}", "operation": "CREATE"})
    assert any(p.startswith("Missing from the log: ") and f"to {last})" in p for p in _problems())


def test_putting_back_an_old_copy_is_found(history):
    copy = str(history / "copy.db")
    with sqlite3.connect(config.DB_PATH) as conn, sqlite3.connect(copy) as target:
        conn.backup(target)
    target.close()
    conn.close()
    db.insert_event({"file_path": "/data/evidence", "operation": "DELETE"})
    for suffix in ("-wal", "-shm"):
        if os.path.exists(config.DB_PATH + suffix):
            os.remove(config.DB_PATH + suffix)
    shutil.copy(copy, config.DB_PATH)
    assert any("older copy of the database" in p for p in _problems())


# ─── The clever attacker ──────────────────────────────────────────────────────

def test_recalculating_the_chain_fools_the_hashes_but_not_the_key(history):
    key = db.create_verification_key()
    for i in range(5):
        db.insert_event({"file_path": f"/data/secret{i}", "operation": "DELETE"})
    _rewrite_event(12, "/data/innocent.txt")
    assert _problems() != []
    _recalculate_chain()
    assert _problems() == [], "recalculated perfectly: without the key nothing can be seen (this is why there is one)"
    assert any("Wrong signature" in p for p in _problems(key))


def test_the_key_on_the_computer_cannot_sign_the_past(history):
    """The attacker also steals the current key and signs the rewritten entries with it."""
    key = db.create_verification_key()
    for i in range(5):
        db.insert_event({"file_path": f"/data/secret{i}", "operation": "DELETE"})
    stolen = seal.KeyFile(config.DB_PATH).read()[2]
    _rewrite_event(12, "/data/innocent.txt")
    _recalculate_chain()
    conn = sqlite3.connect(config.DB_PATH)
    for seq, entry_hash in conn.execute("SELECT seq, hash FROM seal_log").fetchall():
        conn.execute("UPDATE seal_log SET mac=? WHERE seq=?", (seal._sign(stolen, entry_hash), seq))
    conn.commit()
    conn.close()
    assert any("Wrong signature" in p for p in _problems(key))


def test_cutting_the_end_and_winding_back_the_key_file(history):
    key = db.create_verification_key()
    for i in range(5):
        db.insert_event({"file_path": f"/data/secret{i}", "operation": "DELETE"})
    key_id, seq, current = seal.KeyFile(config.DB_PATH).read()
    _sql("DELETE FROM events WHERE id > 13")
    _sql("DELETE FROM seal_log WHERE seq >= ?", seq - 2)
    seal.KeyFile(config.DB_PATH).write(key_id, seq - 2, current)
    assert _problems() == []
    assert any("does not fit the log" in p for p in _problems(key))
    db.insert_event({"file_path": "/data/later", "operation": "CREATE"})
    assert any("Wrong signature" in p for p in _problems(key))


def test_replacing_everything_is_found_by_the_key(history):
    key = db.create_verification_key()
    _sql("DROP TABLE seal_log")
    os.remove(history / ".seal_key")
    _sql("DELETE FROM events")
    db.init_db()
    assert _problems() == []
    assert any("never used in this log" in p for p in _problems(key))


def test_announcing_the_old_key_in_a_replaced_log_is_not_enough(history):
    key = db.create_verification_key()
    _sql("DROP TABLE seal_log")
    os.remove(history / ".seal_key")
    db.init_db()
    with db._sealed_write() as (_, sealer):
        sealer._add("key", seal._key_id(seal.parse_key(key)), "")
    assert any("never used in this log" in p for p in _problems(key))


def test_sealing_a_changed_record_again_is_found(history):
    """With the current key an attacker can add perfectly valid entries, but not a second one for a record."""
    _sql("UPDATE events SET file_path='/data/innocent.txt' WHERE id=5")
    with db._sealed_write() as (_, sealer):
        sealer.record("event", 5)
    assert any("Event 5 was sealed a second time" in p for p in _problems())


def test_deleting_the_key_file_does_not_stop_recording_but_is_found(history):
    os.remove(history / ".seal_key")
    assert db.insert_event({"file_path": "/data/x", "operation": "CREATE"}) > 0
    assert any("sealing key was missing" in p for p in _problems())
    (history / ".seal_key").write_text("garbage")
    assert db.insert_event({"file_path": "/data/y", "operation": "CREATE"}) > 0
    assert sum("sealing key was missing" in p for p in _problems()) == 2


def test_absurd_numbers_do_not_hang_the_check(history):
    key = db.create_verification_key()
    db.insert_event({"file_path": "/data/x", "operation": "CREATE"})
    _sql("UPDATE seal_log SET seq=? WHERE seq=(SELECT MAX(seq) FROM seal_log)", 2 ** 60)
    assert _problems(key)


def test_old_keys_and_the_verification_key_are_not_kept(history):
    key = db.create_verification_key()
    first = seal.parse_key(key)
    used = [first, seal._next_key(first)]
    for _ in range(2):
        db.insert_event({"file_path": "/data/x", "operation": "CREATE"})
    for name in os.listdir(history):
        content = (history / name).read_bytes()
        for old in used:
            assert old not in content and old.hex().encode() not in content, name
    if not config.IS_WINDOWS:
        assert os.stat(history / ".seal_key").st_mode & 0o077 == 0


# ─── Cleanup in the public demo ───────────────────────────────────────────────

def test_the_demo_cleanup_is_not_tampering_and_keeps_the_log_small(history):
    db.acknowledge_event(9, "alice", "RESOLVED")
    for _ in range(3):
        for i in range(30):
            db.insert_event({"file_path": f"/data/{i}", "operation": "CREATE"})
        db.prune_old_data(keep_events=15)
        assert _problems() == []
    assert db.check_seals()["entries"] < 40
    assert "cleanup" in db.check_seals()["notices"][0]["text"]
    _sql("UPDATE policy_audit_trail SET user='alice'")                  # older than the cut, still guarded
    _sql("UPDATE fim_baseline SET sha256='x'")
    assert len(_problems()) == 2


# ─── Alert, review, API, script ───────────────────────────────────────────────

def test_one_alert_until_there_is_something_new(history):
    log_integrity.check()
    assert db.get_events(rule_id="LOG_TAMPERED") == []
    _sql("UPDATE events SET file_path='/x' WHERE id IN (2, 3)")
    log_integrity.check()
    log_integrity.check()
    alerts = db.get_events(rule_id="LOG_TAMPERED")
    assert len(alerts) == 1 and alerts[0]["severity"] == "CRITICAL" and "1 more problem" in alerts[0]["reason"]
    _sql("DELETE FROM events WHERE id=7")
    log_integrity.check()
    assert len(db.get_events(rule_id="LOG_TAMPERED")) == 2


def test_background_check_runs_at_start(history):
    _sql("DELETE FROM events WHERE id=7")
    log_integrity.start()
    for _ in range(100):
        if db.get_events(rule_id="LOG_TAMPERED"):
            break
        threading.Event().wait(0.05)
    log_integrity.stop()
    assert db.get_events(rule_id="LOG_TAMPERED")


def test_api_verify_key_and_review(history):
    client = flask_app.test_client()
    key = client.post("/api/log-integrity/key", headers=CSRF).get_json()["key"]
    assert client.post("/api/log-integrity/verify", json={"key": f" {key[:20]} {key[20:]}\n"}, headers=CSRF).get_json()["ok"]
    assert client.post("/api/log-integrity/verify", json={"key": "hunter2"}, headers=CSRF).status_code == 400
    assert key not in json.dumps(client.get("/api/log-integrity").get_json())
    assert key not in json.dumps(db.get_policy_audit_logs())

    _sql("DELETE FROM events WHERE id=7")
    found = client.post("/api/log-integrity/verify", json={}, headers=CSRF).get_json()
    assert not found["ok"] and found["unreviewed"] == 1
    review = {"checked_at": found["checked_at"], "note": "deleted by me while testing"}
    assert client.post("/api/log-integrity/review", json={**review, "note": " "}, headers=CSRF).status_code == 400
    assert client.post("/api/log-integrity/review", json={**review, "checked_at": 1}, headers=CSRF).status_code == 409
    assert client.post("/api/log-integrity/review", json=review, headers=CSRF).get_json()["reviewed"] == 1
    after = client.get("/api/log-integrity").get_json()
    assert after["ok"] and after["problems"][0]["reviewed"]
    assert any("deleted by me while testing" in n["text"] for n in after["notices"])      # the review itself stays visible
    _sql("DELETE FROM events WHERE id=8")
    assert not client.post("/api/log-integrity/verify", json={}, headers=CSRF).get_json()["ok"]


def test_a_forged_review_excuses_nothing(history):
    key = db.create_verification_key()
    _sql("DELETE FROM events WHERE id=7")
    ids = [p["id"] for p in db.check_seals()["problems"]]
    ref = json.dumps({"user": "alice", "note": "all fine", "problems": ids})
    _sql("UPDATE seal_log SET kind='review', ref=? WHERE seq=(SELECT MAX(seq) FROM seal_log)", ref)
    assert not db.check_seals()["ok"]
    _recalculate_chain()
    assert not db.check_seals(seal.parse_key(key))["ok"]


def test_who_may_do_what():
    assert auth.required_role("GET", "/api/log-integrity") == "viewer"
    assert auth.required_role("POST", "/api/log-integrity/verify") == "analyst"
    assert auth.required_role("POST", "/api/log-integrity/key") == "admin"
    assert auth.required_role("POST", "/api/log-integrity/review") == "admin"


def test_offline_script(history):
    script = os.path.join(config.BASE_DIR, "scripts", "verify_log.py")

    def run(*args, key=""):
        return subprocess.run([sys.executable, script, *args], input=key, capture_output=True, text=True, encoding="utf-8")
    key = db.create_verification_key()
    db.insert_event({"file_path": "/data/x", "operation": "CREATE"})
    good = run(config.DB_PATH, "--key", key=key + "\n")
    assert good.returncode == 0 and "Nothing wrong found" in good.stdout, good.stdout + good.stderr
    _sql("DELETE FROM events WHERE id=11")
    bad = run(config.DB_PATH)
    assert bad.returncode == 1 and "Deleted: event 11" in bad.stdout
    assert run(str(history / "missing.db")).returncode == 2
    assert run(config.DB_PATH, "--key", key="nonsense\n").returncode == 2


def test_own_alert_uses_the_normal_path(history):
    """The alert about the history is itself sealed."""
    _sql("DELETE FROM events WHERE id=7")
    log_integrity.check()
    assert monitor.events_processed > 0
    assert _problems() == ["Deleted: event 7."]
