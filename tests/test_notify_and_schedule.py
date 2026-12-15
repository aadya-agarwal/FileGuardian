"""Alert emails, sent to a real (tiny) mail server on this computer, and scheduled scans."""
import os
import socketserver
import threading
import time

import pytest

import config
from app import app as flask_app
from core import auth, fim, monitor, notify, scan_schedule
from core.security import csrf_token
from database import db
from routes import api as api_routes

CSRF = {"X-CSRF-Token": csrf_token()}


class _MailServer(socketserver.ThreadingTCPServer):
    allow_reuse_address, daemon_threads = True, True

    def __init__(self):
        self.mails, self.refuse, self.logins = [], False, 0
        super().__init__(("127.0.0.1", 0), _Conversation)
        threading.Thread(target=self.serve_forever, daemon=True).start()


class _Conversation(socketserver.StreamRequestHandler):
    def handle(self):
        def say(line):
            self.wfile.write(line.encode() + b"\r\n")
        say("220 test")
        while line := self.rfile.readline().decode(errors="replace").strip():
            verb = line.split()[0].upper()
            if verb == "EHLO":
                say("250-test")
                say("250 AUTH PLAIN")
            elif verb == "AUTH":
                self.server.logins += 1
                say("535 5.7.8 bad credentials for secret-user")
            elif verb == "DATA":
                if self.server.refuse:
                    say("554 no")
                    continue
                say("354 go")
                body = []
                while (text := self.rfile.readline().decode(errors="replace").rstrip("\r\n")) != ".":
                    body.append(text)
                self.server.mails.append("\n".join(body))
                say("250 ok")
            elif verb == "QUIT":
                return say("221 bye")
            else:
                say("250 ok")


@pytest.fixture
def mail(monkeypatch):
    db.init_db()
    server = _MailServer()
    for name, value in {"SMTP_HOST": "127.0.0.1", "SMTP_PORT": server.server_address[1], "SMTP_USER": "", "SMTP_PASSWORD": "",
                        "ALERT_EMAIL_FROM": "fg@example.com", "ALERT_EMAIL_TO": ["admin@example.com"], "DEMO_MODE": False}.items():
        monkeypatch.setattr(config, name, value)
    monkeypatch.setattr(notify, "last_error", None)
    monkeypatch.setattr(notify, "last_sent", None)
    while not notify._alerts.empty():
        notify._alerts.get()
    db.set_policy_config(notify.SETTING, "HIGH")
    api_routes.EMAIL_TESTS.reset()
    yield server
    notify.stop()
    server.shutdown()
    server.server_close()


def _wait(condition, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.05)
    return False


# ─── Emails ───────────────────────────────────────────────────────────────────

def test_alerts_of_one_attack_arrive_in_one_email(mail):
    event = {"status": "SUSPICIOUS", "severity": "CRITICAL", "rule_id": "FIM_HASH_MISMATCH"}
    for i in range(60):
        notify.on_event({**event, "reason": f"Integrity violation {i}"})
    notify.on_event({**event, "severity": "MEDIUM", "reason": "not important"})
    notify.start()
    assert _wait(lambda: mail.mails)
    time.sleep(1)
    assert len(mail.mails) == 1
    text = mail.mails[0]
    assert "Subject: FileGuardian: 60 alerts, worst: CRITICAL" in text and "To: admin@example.com" in text
    assert "Integrity violation 0" in text and "... and 10 more" in text and "not important" not in text


def test_a_file_name_cannot_forge_parts_of_the_email(mail):
    evil = "/data/x\r\nBcc: victim@example.com\r\n\r\nYour account is fine.txt"
    notify._deliver(*notify._compose([{"timestamp": 0, "severity": "HIGH", "rule_id": "X", "reason": f"changed: {evil}", "process": evil}]))
    assert "\nBcc:" not in mail.mails[0] and "\nYour account" not in mail.mails[0]


def test_a_failing_server_is_retried_and_nothing_is_lost(mail, monkeypatch):
    monkeypatch.setattr(notify, "RETRY_SECS", 0.3)
    mail.refuse = True
    notify.start()
    monitor.record_own_action("/data/a.txt", "DELETE", "first", "PROTECTED_DELETE", "CRITICAL")
    assert _wait(lambda: notify.last_error) and "refused the message" in notify.last_error
    mail.refuse = False
    assert _wait(lambda: mail.mails) and "first" in mail.mails[0]
    assert notify.last_error is None


def test_password_is_never_sent_unencrypted_to_another_computer(mail, monkeypatch):
    monkeypatch.setattr(config, "SMTP_USER", "secret-user")
    monkeypatch.setattr(config, "SMTP_PASSWORD", "secret-password")
    monkeypatch.setattr(notify, "_LOCAL", ())                    # treat the test server as a remote one
    with pytest.raises(Exception, match="no encryption"):
        notify.send_test()
    assert mail.logins == 0 and mail.mails == []


def test_wrong_password_is_explained_without_details(mail, monkeypatch, caplog):
    monkeypatch.setattr(config, "SMTP_USER", "secret-user")
    monkeypatch.setattr(config, "SMTP_PASSWORD", "secret-password")
    resp = flask_app.test_client().post("/api/notifications/test", headers=CSRF)
    assert resp.status_code == 502 and "refused the user name or password" in resp.get_json()["error"]
    assert "secret" not in resp.get_data(as_text=True) + caplog.text


def test_api(mail, monkeypatch):
    client = flask_app.test_client()
    assert client.post("/api/notifications/test", headers=CSRF).status_code == 200 and len(mail.mails) == 1
    codes = [client.post("/api/notifications/test", headers=CSRF).status_code for _ in range(3)]
    assert codes[-1] == 429
    info = client.get("/api/notifications").get_json()
    assert info["configured"] and "password" not in str(info).lower()
    assert auth.required_role("GET", "/api/notifications") == "admin"
    assert client.post("/api/settings", json={"email_min_severity": "loud"}, headers=CSRF).status_code == 400
    assert client.post("/api/settings", json={"scan_every_minutes": -1}, headers=CSRF).status_code == 400
    monkeypatch.setattr(config, "SMTP_HOST", "")
    assert client.post("/api/notifications/test", headers=CSRF).status_code == 400
    notify.start()
    assert notify._thread is None


def test_never_in_the_public_demo(mail, monkeypatch):
    monkeypatch.setattr(config, "DEMO_MODE", True)
    assert not notify.configured()


# ─── Scheduled scans ──────────────────────────────────────────────────────────

@pytest.fixture
def baselined(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "db" / "fileguardian.db"))
    (tmp_path / "db").mkdir()
    db.init_db()
    monkeypatch.setattr(scan_schedule, "_reported", set())
    files = tmp_path / "files"
    files.mkdir()
    for i in range(3):
        (files / f"{i}.conf").write_text("approved")
    return files


def test_changes_made_while_nobody_watched_raise_one_alert_each(baselined):
    fim.add_to_baseline(str(baselined))
    assert scan_schedule.run_scan()["status"] == "CLEAN" and db.get_events() == []
    (baselined / "0.conf").write_text("tampered")
    os.remove(baselined / "1.conf")
    scan_schedule.run_scan()
    alerts = {os.path.basename(e["file_path"]): e for e in db.get_events()}
    assert alerts["0.conf"]["rule_id"] == "FIM_HASH_MISMATCH" and alerts["1.conf"]["rule_id"] == "FIM_FILE_DELETED"
    assert "scheduled scan" in alerts["0.conf"]["reason"]
    scan_schedule.run_scan()
    assert len(db.get_events()) == 2, "the same problem was reported again"
    (baselined / "0.conf").write_text("tampered again")
    scan_schedule.run_scan()
    assert len(db.get_events()) == 3


def test_many_changes_do_not_flood(baselined):
    for i in range(50):
        (baselined / f"many{i}.conf").write_text("approved")
    fim.add_to_baseline(str(baselined))
    for i in range(50):
        os.remove(baselined / f"many{i}.conf")
    scan_schedule.run_scan()
    assert len(db.get_events()) == scan_schedule._MAX_ALERTS + 1


def test_when_the_next_scan_is_due(baselined):
    assert scan_schedule.next_run() is None                            # off by default
    db.set_policy_config(scan_schedule.SETTING, 60)
    assert scan_schedule.next_run() is None                            # nothing approved yet
    fim.add_to_baseline(str(baselined))
    assert scan_schedule.next_run() < time.time()                      # never scanned: now
    scan_schedule.run_scan()
    assert 59 * 60 < scan_schedule.next_run() - time.time() <= 60 * 60
