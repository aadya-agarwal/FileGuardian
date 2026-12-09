"""
Authentication and role-based access control tests.

Feature tests run with auth off (see conftest.py); every test here turns it on.
"""
import io
import time

import pytest

import config
from core import auth
from core.security import csrf_token
from database import db
from routes import auth as auth_routes
from app import app as flask_app

CSRF = {"X-CSRF-Token": csrf_token()}
PASSWORDS = {"admin": "admin-pass-123", "analyst": "analyst-pass-123", "viewer": "viewer-pass-123"}


_POLICY_ATTRS = ("REPEATED_ACCESS_THRESHOLD", "PROTECTED_FILES", "PROTECTED_EXTENSIONS",
                 "APPROVED_PROCESSES", "UNAUTHORIZED_USERS")


@pytest.fixture(autouse=True)
def auth_on(monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", True)
    monkeypatch.setattr(config, "DEMO_MODE", False)
    # Some tests change policy settings (e.g. the repeated-access threshold). Those are
    # persisted in the shared test database, so snapshot and restore them: otherwise a
    # later test file silently runs with a different threshold (this broke CI on Windows).
    for attr in _POLICY_ATTRS:
        monkeypatch.setattr(config, attr, getattr(config, attr))
    db.init_db()
    with db.get_read_db() as conn:
        saved_config = [tuple(r) for r in conn.execute("SELECT * FROM policy_config")]
        saved_rules = [tuple(r) for r in conn.execute("SELECT * FROM policy_rules")]
    with db.get_write_db() as conn:
        conn.execute("DELETE FROM users")
    auth_routes.LOGIN_PER_CLIENT.reset()
    auth_routes.LOGIN_PER_ACCOUNT.reset()
    auth._setup_token = None
    yield
    with db.get_write_db() as conn:
        conn.execute("DELETE FROM users")
        conn.execute("DELETE FROM policy_config")
        conn.execute("DELETE FROM policy_rules")
        if saved_config:
            conn.executemany(f"INSERT INTO policy_config VALUES ({','.join('?' * len(saved_config[0]))})", saved_config)
        if saved_rules:
            conn.executemany(f"INSERT INTO policy_rules VALUES ({','.join('?' * len(saved_rules[0]))})", saved_rules)


def new_client():
    flask_app.config["TESTING"] = True
    return flask_app.test_client()


def make_user(name: str, role: str, password: str = None) -> str:
    password = password or PASSWORDS[role]
    db.create_user(name, auth.hash_password(password), role)
    return password


def login(client, name: str, password: str):
    return client.post("/api/auth/login", json={"username": name, "password": password}, headers=CSRF)


def signed_in(role: str, name: str = None):
    name = name or f"{role}1"
    pw = make_user(name, role)
    c = new_client()
    assert login(c, name, pw).status_code == 200
    return c


# ─── Anonymous access ─────────────────────────────────────────────────────────

def test_anonymous_api_requests_get_401():
    make_user("admin1", "admin")
    c = new_client()
    for path in ("/api/stats", "/api/events", "/api/stream", "/api/export/events.csv"):
        r = c.get(path)
        assert r.status_code == 401, path
        assert r.get_json()["error"] == "Sign in required."


def test_anonymous_pages_redirect_to_login_with_next():
    make_user("admin1", "admin")
    r = new_client().get("/alerts?severity=HIGH")
    assert r.status_code == 302
    assert r.headers["Location"].startswith("/login?next=/alerts")


def test_public_paths_stay_reachable():
    make_user("admin1", "admin")
    c = new_client()
    assert c.get("/login").status_code == 200
    assert c.get("/healthz").status_code == 200
    assert c.get("/static/css/style.css").status_code == 200


def test_no_accounts_redirects_to_setup():
    r = new_client().get("/")
    assert r.status_code == 302 and r.headers["Location"] == "/setup"


# ─── First-run setup ──────────────────────────────────────────────────────────

def test_setup_requires_the_one_time_token():
    token = auth.setup_token()
    c = new_client()
    bad = c.post("/api/auth/setup", json={"token": "guess", "username": "boss", "password": "a-strong-pass"}, headers=CSRF)
    assert bad.status_code == 403 and db.count_users() == 0

    ok = c.post("/api/auth/setup", json={"token": token, "username": "boss", "password": "a-strong-pass"}, headers=CSRF)
    assert ok.status_code == 200 and ok.get_json()["user"] == {"username": "boss", "role": "admin"}
    assert c.get("/api/stats").status_code == 200            # signed in straight away

    again = new_client().post("/api/auth/setup", json={"token": token, "username": "evil", "password": "another-pass1"},
                              headers=CSRF)
    assert again.status_code == 409 and db.count_users() == 1
    assert new_client().get("/setup").status_code == 302     # setup page closes for good


def test_setup_announcement_prints_link(capsys):
    from app import _announce_setup
    _announce_setup()
    out = capsys.readouterr().out
    assert "/setup?token=" + auth.setup_token() in out


# ─── Login ────────────────────────────────────────────────────────────────────

def test_login_sets_hardened_cookie():
    pw = make_user("alice", "viewer")
    r = login(new_client(), "alice", pw)
    assert r.status_code == 200
    cookie = r.headers["Set-Cookie"]
    assert "fg_session=" in cookie and "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_wrong_password_and_unknown_user_get_the_same_answer():
    make_user("alice", "viewer")
    c = new_client()
    wrong = login(c, "alice", "not-the-password")
    unknown = login(c, "nobody", "not-the-password")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.get_json() == unknown.get_json() == {"error": "Invalid username or password."}


def test_unknown_user_still_costs_a_hash_check(monkeypatch):
    calls = []
    real = auth.check_password_hash
    monkeypatch.setattr(auth, "check_password_hash", lambda h, p: calls.append(h) or real(h, p))
    assert auth.authenticate("nobody", "whatever-password") is None
    assert calls == [auth._DUMMY_HASH]


def test_login_is_rate_limited_per_account():
    make_user("alice", "viewer")
    c = new_client()
    codes = [login(c, "alice", f"wrong-{i}").status_code for i in range(6)]
    assert codes[:5] == [401] * 5 and codes[5] == 429
    blocked = login(c, "alice", PASSWORDS["viewer"])         # even the right password waits
    assert blocked.status_code == 429 and int(blocked.headers["Retry-After"]) >= 1


def test_login_is_rate_limited_per_client_across_accounts():
    c = new_client()
    codes = [login(c, f"user{i}", "wrong-password").status_code for i in range(11)]
    assert codes[:10] == [401] * 10 and codes[10] == 429


def test_login_requires_csrf_token():
    pw = make_user("alice", "viewer")
    r = new_client().post("/api/auth/login", json={"username": "alice", "password": pw})
    assert r.status_code == 403


def test_login_rejects_open_redirect():
    pw = make_user("alice", "viewer")
    c = new_client()
    r = c.post("/api/auth/login", json={"username": "alice", "password": pw, "next": "//evil.example/x"}, headers=CSRF)
    assert r.get_json()["next"] == "/"


def test_login_page_next_parameter_is_sanitised():
    make_user("alice", "viewer")
    html = new_client().get("/login?next=https://evil.example").get_data(as_text=True)
    assert "evil.example" not in html


def test_session_id_changes_on_login():
    pw = make_user("alice", "viewer")
    c = new_client()
    with c.session_transaction() as s:
        s["planted"] = "attacker-chosen"                     # simulate a fixated pre-login session
    login(c, "alice", pw)
    with c.session_transaction() as s:
        assert "planted" not in s and s["uid"]


def test_logout_ends_the_session():
    c = signed_in("viewer")
    assert c.post("/api/auth/logout", headers=CSRF).status_code == 200
    assert c.get("/api/stats").status_code == 401


# ─── Roles ────────────────────────────────────────────────────────────────────

def test_viewer_can_read_but_not_change():
    c = signed_in("viewer")
    assert c.get("/api/stats").status_code == 200
    assert c.get("/").status_code == 200
    r = c.post("/api/fim/scan", headers=CSRF)
    assert r.status_code == 403
    assert r.get_json()["error"] == "Your role (viewer) cannot do this; it needs analyst."


def test_analyst_can_triage_but_not_configure():
    c = signed_in("analyst")
    ev_id = db.insert_event({"timestamp": time.time(), "file_path": "/tmp/a.pem", "operation": "MODIFY",
                             "status": "SUSPICIOUS", "severity": "HIGH", "rule_id": "SENSITIVE_EXT"})
    assert c.post(f"/api/alerts/{ev_id}/ack", json={"status": "INVESTIGATING"}, headers=CSRF).status_code == 200
    assert c.post("/api/fim/scan", headers=CSRF).status_code == 200
    assert c.put("/api/rules/SENSITIVE_EXT", json={"enabled": 0}, headers=CSRF).status_code == 403
    assert c.post("/api/monitor/stop", headers=CSRF).status_code == 403


def test_admin_can_configure():
    c = signed_in("admin")
    assert c.put("/api/rules/SENSITIVE_EXT", json={"enabled": 1}, headers=CSRF).status_code == 200


@pytest.mark.parametrize("method,path", [
    ("POST", "/api/monitor/start"), ("POST", "/api/monitor/stop"), ("POST", "/api/settings"),
    ("POST", "/api/policy/config"), ("POST", "/api/fim/baseline/init"), ("DELETE", "/api/fim/baseline"),
    ("POST", "/api/benchmark/run"), ("POST", "/api/users"), ("DELETE", "/api/users/x"),
    ("POST", "/api/some/future/endpoint"),
])
def test_unlisted_writes_default_to_admin(method, path):
    assert auth.required_role(method, path) == "admin"


def test_policy_table_for_reads_and_triage():
    assert auth.required_role("GET", "/api/events") == "viewer"
    assert auth.required_role("GET", "/api/users") == "admin"
    assert auth.required_role("GET", "/api/process/1") == "admin"
    assert auth.required_role("POST", "/api/alerts/7/ack") == "analyst"
    assert auth.required_role("PUT", "/api/incidents/INC-1/status") == "analyst"
    assert auth.required_role("POST", "/api/auth/logout") == "viewer"
    assert auth.required_role("POST", "/api/auth/login") is None


def test_account_list_is_admin_only_and_never_leaks_hashes():
    assert signed_in("viewer").get("/api/users").status_code == 403
    users = signed_in("admin").get("/api/users").get_json()
    assert {u["username"] for u in users} == {"viewer1", "admin1"}
    assert all("password_hash" not in u for u in users)


# ─── Audit identity ───────────────────────────────────────────────────────────

def test_audit_records_the_signed_in_account_not_the_request_body():
    c = signed_in("analyst", "dana")
    ev_id = db.insert_event({"timestamp": time.time(), "file_path": "/tmp/b.pem", "operation": "MODIFY",
                             "status": "SUSPICIOUS", "severity": "HIGH", "rule_id": "SENSITIVE_EXT"})
    c.post(f"/api/alerts/{ev_id}/ack", json={"status": "RESOLVED", "user": "the-ceo"}, headers=CSRF)
    assert db.get_event_by_id(ev_id)["ack_by"] == "dana"


def test_policy_changes_are_attributed_to_the_admin():
    c = signed_in("admin", "root-admin")
    c.post("/api/settings", json={"repeated_access_threshold": 12}, headers=CSRF)
    latest = db.get_policy_audit_logs(limit=1)[0]
    assert latest["user"] == "root-admin"


# ─── Account changes end old sessions ─────────────────────────────────────────

def test_role_change_signs_out_existing_sessions():
    admin = signed_in("admin")
    victim = signed_in("analyst", "eve")
    assert victim.get("/api/stats").status_code == 200
    assert admin.put("/api/users/eve", json={"role": "viewer"}, headers=CSRF).status_code == 200
    assert victim.get("/api/stats").status_code == 401


def test_password_reset_signs_out_existing_sessions():
    admin = signed_in("admin")
    victim = signed_in("viewer", "frank")
    admin.put("/api/users/frank", json={"password": "brand-new-pass-1"}, headers=CSRF)
    assert victim.get("/api/stats").status_code == 401
    assert login(new_client(), "frank", "brand-new-pass-1").status_code == 200


def test_deleted_account_session_stops_working():
    admin = signed_in("admin")
    gone = signed_in("viewer", "gina")
    admin.delete("/api/users/gina", headers=CSRF)
    assert gone.get("/api/stats").status_code == 401


def test_change_own_password_keeps_this_session_ends_others():
    pw = make_user("hana", "viewer")
    here, elsewhere = new_client(), new_client()
    login(here, "hana", pw)
    login(elsewhere, "hana", pw)
    bad = here.put("/api/auth/password", json={"current_password": "wrong", "new_password": "next-pass-123"}, headers=CSRF)
    assert bad.status_code == 403
    ok = here.put("/api/auth/password", json={"current_password": pw, "new_password": "next-pass-123"}, headers=CSRF)
    assert ok.status_code == 200
    assert here.get("/api/stats").status_code == 200
    assert elsewhere.get("/api/stats").status_code == 401


# ─── Account rules ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("password,reason", [
    ("short", "at least"), ("ivan-the-user", "same as the username"), ("password123", "too common"),
])
def test_weak_passwords_are_rejected(password, reason):
    r = signed_in("admin").post("/api/users", json={"username": "ivan-the-user", "role": "viewer", "password": password},
                                headers=CSRF)
    assert r.status_code == 400 and reason in r.get_json()["error"]


@pytest.mark.parametrize("username", ["ab", "has space", "<script>", "x" * 33])
def test_invalid_usernames_are_rejected(username):
    r = signed_in("admin").post("/api/users", json={"username": username, "role": "viewer", "password": "good-pass-123"},
                                headers=CSRF)
    assert r.status_code == 400


def test_duplicate_usernames_are_rejected_case_insensitively():
    admin = signed_in("admin")
    admin.post("/api/users", json={"username": "Jamie", "role": "viewer", "password": "good-pass-123"}, headers=CSRF)
    r = admin.post("/api/users", json={"username": "jamie", "role": "viewer", "password": "good-pass-123"}, headers=CSRF)
    assert r.status_code == 409


def test_last_admin_cannot_be_removed_or_demoted():
    admin = signed_in("admin", "only-admin")
    other = signed_in("admin", "second-admin")
    assert other.delete("/api/users/only-admin", headers=CSRF).status_code == 200
    # second-admin is now the last one
    assert db.count_admins() == 1
    assert other.put("/api/users/second-admin", json={"role": "viewer"}, headers=CSRF).status_code == 409
    assert other.delete("/api/users/second-admin", headers=CSRF).status_code == 409   # also: can't delete yourself
    del admin


def test_passwords_are_stored_hashed():
    make_user("kim", "viewer", "plain-text-pass-1")
    stored = db.get_user("kim")["password_hash"]
    assert "plain-text-pass-1" not in stored and stored.startswith("scrypt:")


def test_api_responses_are_not_cached():
    r = signed_in("viewer").get("/api/stats")
    assert r.headers["Cache-Control"] == "no-store"


# ─── Demo mode stays login-free and read-only ─────────────────────────────────

def test_demo_needs_no_login_and_stays_read_only(monkeypatch):
    monkeypatch.setattr(config, "DEMO_MODE", True)
    c = new_client()
    assert c.get("/api/stats").status_code == 200
    assert c.get("/login").status_code == 302
    assert c.post("/api/monitor/stop", headers=CSRF).status_code == 403


# ─── Command-line account management ──────────────────────────────────────────

def test_manage_users_cli(monkeypatch, capsys):
    from scripts import manage_users
    monkeypatch.setattr("sys.stdin", io.StringIO("cli-pass-1234\n"))
    assert manage_users.main(["add", "lee", "--role", "analyst", "--password-stdin"]) == 0
    assert db.get_user("lee")["role"] == "analyst"
    assert login(new_client(), "lee", "cli-pass-1234").status_code == 200

    manage_users.main(["list"])
    assert "lee" in capsys.readouterr().out

    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    with pytest.raises(SystemExit) as exc:
        manage_users.main(["passwd", "lee", "--password-stdin"])
    assert "at least" in str(exc.value)


# Runs last in this file, after tests that change policy settings
def test_policy_settings_are_restored_between_tests():
    """Guard for the fixture above: the next test must see the original threshold."""
    assert config.REPEATED_ACCESS_THRESHOLD == 10
    assert "repeated_access_threshold" not in db.get_policy_config() or \
        int(db.get_policy_config()["repeated_access_threshold"]) == 10
