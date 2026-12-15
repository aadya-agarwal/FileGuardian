"""Protected files in Settings, incident ids, readable buttons, and case-only renames on Windows."""
import glob
import os
import re
import tempfile
import time

import pytest

import config
from app import app as flask_app
from core import incident_manager, monitor, policy_engine
from core.security import csrf_token
from database import db

CSRF = {"X-CSRF-Token": csrf_token()}


@pytest.fixture
def folder(monkeypatch):
    db.init_db()
    saved = db.get_policy_config()
    for attr in ("PROTECTED_FILES", "PROTECTED_EXTENSIONS", "APPROVED_PROCESSES", "UNAUTHORIZED_USERS", "REPEATED_ACCESS_THRESHOLD"):
        monkeypatch.setattr(config, attr, getattr(config, attr))
    root = os.path.realpath(tempfile.mkdtemp(prefix="fg_small_"))
    yield root
    monitor.stop_monitoring()
    for key in ("protected_files", "protected_extensions"):
        db.set_policy_config(key, saved[key])


def _write(path, text="original"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    return path


def _save(files):
    return flask_app.test_client().post("/api/settings", json={"protected_files": files}, headers=CSRF)


# ─── Protected files ──────────────────────────────────────────────────────────

def test_protected_files_saved_in_settings_are_protected(folder):
    path = _write(os.path.join(folder, "finance", "payroll.csv"))
    monitor.start_monitoring(folder)
    answer = _save([" finance/payroll.csv ", "", f'"{path}"']).get_json()      # relative, blank line, "Copy as path"
    assert answer["protected_files"] == [path] and answer["notes"] == []
    assert policy_engine._is_protected(path)
    html = flask_app.test_client().get("/settings").get_data(as_text=True)
    assert "payroll.csv</textarea>" in html
    _write(path, "changed")
    deadline = time.time() + 20
    while time.time() < deadline:
        if [e for e in db.get_events(limit=50, rule_id="PROTECTED_MODIFY") if e["file_path"] == path]:
            return
        time.sleep(0.05)
    pytest.fail("a change to a file protected in Settings raised no alert")


def test_protected_files_that_will_not_work_are_pointed_out(folder):
    monitor.start_monitoring(folder)
    outside = os.path.join(tempfile.gettempdir(), "elsewhere.txt")
    notes = _save(["missing.txt", outside]).get_json()["notes"]
    assert len(notes) == 2 and notes[0].startswith("Does not exist yet") and notes[1].startswith("Outside the monitored")


@pytest.mark.parametrize("body", [
    {"protected_files": "payroll.csv"}, {"protected_files": [1]}, {"protected_files": [os.path.abspath(os.sep)]},
    {"protected_extensions": ".key"}, {"unauthorized_users": [None]},
])
def test_bad_settings_change_nothing(folder, body):
    before = db.get_policy_config()
    resp = flask_app.test_client().post("/api/settings", json={"repeated_access_threshold": 77, **body}, headers=CSRF)
    assert resp.status_code == 400
    assert db.get_policy_config() == before


# ─── Incident ids ─────────────────────────────────────────────────────────────

def test_incident_ids_hold_no_date_and_no_lookalikes():
    ids = {incident_manager._generate_incident_id() for _ in range(5000)}
    assert len(ids) == 5000
    assert all(re.fullmatch(r"INC-[2-9A-HJKMNP-Z]{4}-[2-9A-HJKMNP-Z]{4}", i) for i in ids)


# ─── Buttons ──────────────────────────────────────────────────────────────────

def _contrast(a, b):
    def light(colour):
        parts = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, bl = (p / 12.92 if p <= 0.04045 else ((p + 0.055) / 1.055) ** 2.4 for p in parts)
        return 0.2126 * r + 0.7152 * g + 0.0722 * bl
    high, low = sorted((light(a), light(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def test_button_text_is_readable():
    """WCAG AA asks for 4.5 to 1; white on cyan had 2.1."""
    with open(os.path.join(config.STATIC_DIR, "css", "style.css"), encoding="utf-8") as fh:
        css = fh.read()
    colours = dict(re.findall(r"--([\w-]+):\s*(#[0-9a-fA-F]{6})", css))
    css = re.sub(r"var\(--([\w-]+)\)", lambda m: colours.get(m.group(1), m.group(0)), css).replace("#fff;", "#ffffff;")
    checked = 0
    for selector, rules in re.findall(r"^(\.btn-(?:primary|danger)|\.btn-sm\.btn-\w+)\s*\{([^}]*)\}", css, re.M):
        text = re.search(r"(?<![-\w])color: (#\w{6})", rules).group(1)
        for background in re.findall(r"#\w{6}", re.search(r"background: ([^;]*);", rules).group(1)):
            assert _contrast(text, background) >= 4.5, (selector, text, background)
            checked += 1
    assert checked >= 9
    for path in glob.glob(os.path.join(config.BASE_DIR, "templates", "*.html")):
        with open(path, encoding="utf-8") as fh:
            assert not re.search(r'class="btn-[^"]*"[^>]*style="background:\s*(?:var\(--(?:accent|green|red|blue)\)|#)', fh.read()), path


# ─── Case-only renames (Windows) ──────────────────────────────────────────────

@pytest.mark.skipif(not config.IS_WINDOWS, reason="Windows file names ignore case")
@pytest.mark.parametrize("name", ["app.conf", "über.conf"])
def test_tampering_after_a_case_only_rename_is_flagged(folder, name):
    from core import fim
    path = _write(os.path.join(folder, name))
    fim.add_to_baseline(path)
    monitor.start_monitoring(folder)
    renamed = os.path.join(folder, name.upper())
    os.rename(path, renamed)
    time.sleep(0.6)
    monitor.drain()
    mine = [e for e in db.get_events(limit=100) if e["file_path"].startswith(folder)]
    assert not [e for e in mine if e["status"] == "SUSPICIOUS"], "the rename alone changes nothing"
    _write(renamed, "tampered")
    deadline = time.time() + 20
    while time.time() < deadline:
        if [e for e in db.get_events(limit=100, rule_id="FIM_HASH_MISMATCH") if e["file_path"].startswith(folder)]:
            break
        time.sleep(0.05)
    else:
        pytest.fail("tampering with the renamed file raised no alert")
    fim.add_to_baseline(renamed)                       # approving it again must not leave the old entry behind
    assert [b["file_path"] for b in db.get_fim_baseline() if b["file_path"].startswith(folder)] == [renamed]
    db.delete_fim_baseline(renamed)
    assert db.check_seals()["problems"] == [] or all("baseline" not in p["id"] for p in db.check_seals()["problems"])
