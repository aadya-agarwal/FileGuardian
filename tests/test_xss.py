"""
XSS regression tests.

File names, owners and other event fields come straight from the filesystem, so
an attacker who can create a file in a watched folder controls them. These tests
make sure such values can never be interpreted as HTML by the dashboard:

  * server-rendered pages rely on Jinja's autoescaping (checked with a real
    malicious event), and
  * client-rendered tables must pass every interpolated value through esc()
    (checked statically, so a future template change cannot quietly regress).
"""
import glob
import os
import re
import time

import pytest

import config
from database import db
from core import incident_manager
from app import app as flask_app

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAYLOAD = '<img src=x onerror="alert(document.domain)">'
EVIL_PATH = os.path.join(config.DEFAULT_WATCH_DIR, f"report{PAYLOAD}.pem")


@pytest.fixture
def client():
    flask_app.config["TESTING"] = True
    return flask_app.test_client()


@pytest.fixture
def evil_event():
    db.init_db()
    ev = {
        "timestamp": time.time(), "file_path": EVIL_PATH, "operation": "MODIFY",
        "process_name": PAYLOAD, "username": PAYLOAD, "owner": PAYLOAD,
        "status": "SUSPICIOUS", "severity": "HIGH", "rule_id": "SENSITIVE_EXT",
        "reason": f"Access to sensitive file type: {EVIL_PATH}",
    }
    ev["id"] = db.insert_event(ev)
    inc_id = incident_manager.process_event_for_incidents(ev)
    return ev, inc_id


# ─── Server-rendered pages ────────────────────────────────────────────────────

@pytest.mark.parametrize("page", ["/", "/alerts", "/incidents", "/live", "/files"])
def test_server_rendered_pages_escape_event_data(client, evil_event, page):
    html = client.get(page).get_data(as_text=True)
    assert "<img src=x" not in html


def test_incident_page_escapes_event_data(client, evil_event):
    _, inc_id = evil_event
    assert inc_id
    html = client.get(f"/incident/{inc_id}").get_data(as_text=True)
    assert "<img src=x" not in html
    assert "&lt;img src=x" in html          # shown as text, not dropped


def test_file_detail_page_escapes_path(client, evil_event):
    html = client.get("/file-detail", query_string={"path": EVIL_PATH}).get_data(as_text=True)
    assert "<img src=x" not in html


def test_api_returns_json_not_html(client, evil_event):
    r = client.get("/api/events?limit=5")
    assert r.mimetype == "application/json"
    assert r.headers.get("X-Content-Type-Options") == "nosniff"


# ─── Client-rendered HTML (static guard) ──────────────────────────────────────

_PLACEHOLDER = re.compile(r"\$\{((?:[^{}]|\{[^{}]*\})*)\}")

# Placeholders reviewed as safe: numbers, ids, constants and plain-text contexts.
# Anything else must be wrapped in esc(...) or encodeURIComponent(...).
_REVIEWED_SAFE = {
    "static/js/main.js": {
        "ev.rule_id || 'SUSPICIOUS'",       # browser Notification body: plain text, never HTML
        "ev.reason || 'Anomaly detected'",
        "ev.file_path",
    },
    "templates/alerts.html": {"eventId"},                         # integer id in URLs / element ids
    "templates/analytics.html": {"Date.now()"},
    "templates/fim.html": {"res.files_processed", "res.total_files",
                           "res.mismatches", "res.missing_files"},  # set via innerText
    "templates/live.html": {"ts(ev.timestamp)", "secs", "SEV_CLASS[hit.severity]||''"},
    "templates/settings.html": {
        "c.ok?'badge-success':'badge-danger'",
        "c.ok?'AVAILABLE':(c.optional?'UNAVAILABLE (OPTIONAL)':'NOT INSTALLED')",
        # Accounts table: these ternaries only ever produce fixed literal strings
        "u.username === ME ? ' <span class=\"acct-you\">(you)</span>' : ''",
        "u.username === ME ? 'disabled' : ''",
        "u.username === ME ? '' : '<button type=\"button\" class=\"btn-sm acct-delete\">Delete</button>'",
        "['viewer','analyst','admin'].map(r => `<option value=\"${r}\" ${r === u.role ? 'selected' : ''}>${r}</option>`).join('')",
        # Account messages go to textContent / confirm() / prompt(): plain text, never HTML
        # (usernames are also restricted server-side to [A-Za-z0-9_.-])
        "name", "e.target.value", "body.username", "body.role",
    },
}


def _unescaped_placeholders(root: str = ROOT):
    found = []
    files = glob.glob(os.path.join(root, "templates", "*.html")) + glob.glob(os.path.join(root, "static", "js", "*.js"))
    for path in files:
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        src = open(path, encoding="utf-8").read()
        for m in _PLACEHOLDER.finditer(src):
            expr = m.group(1).strip()
            if expr.startswith(("esc(", "encodeURIComponent(")):
                continue
            if expr.startswith(("files.map(", "checks.map(")):
                continue                     # nested template; its own placeholders are checked too
            if expr in _REVIEWED_SAFE.get(rel, set()):
                continue
            line = src[:m.start()].count("\n") + 1
            found.append(f"{rel}:{line}: ${{{expr}}}")
    return found


def test_every_client_side_placeholder_is_escaped():
    offenders = _unescaped_placeholders()
    assert not offenders, (
        "Values interpolated into HTML must be wrapped in esc() (see static/js/main.js), "
        "or reviewed and added to _REVIEWED_SAFE:\n  " + "\n  ".join(offenders)
    )


def test_guard_catches_a_raw_field(tmp_path):
    """The guard itself must flag an unescaped field, or the test above proves nothing."""
    tpl = tmp_path / "templates"
    tpl.mkdir()
    (tpl / "bad.html").write_text("<script>el.innerHTML = `<td>${f.file_path}</td>`;</script>", encoding="utf-8")
    (tmp_path / "static" / "js").mkdir(parents=True)
    assert _unescaped_placeholders(str(tmp_path)) == ["templates/bad.html:1: ${f.file_path}"]


def test_esc_helper_escapes_all_html_metacharacters():
    js = open(os.path.join(ROOT, "static", "js", "main.js"), encoding="utf-8").read()
    body = js[js.index("function esc("):]
    for ch, ent in {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}.items():
        assert ch in body and ent in body
