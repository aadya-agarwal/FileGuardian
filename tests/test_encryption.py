"""Files that look encrypted: found when they are, and ordinary dense files left alone."""
import base64
import os
import tempfile
import time
import zipfile
import zlib

import pytest

import config
from core import encryption, folder_lock, monitor, policy_engine
from database import db

TEXT = ("id,name,amount,note\n" + "".join(f"{i},Customer {i},{i * 37 % 1000},paid on time\n" for i in range(400))).encode()
RANDOM = os.urandom(20_000)
JPEG = b"\xff\xd8\xff\xe0" + os.urandom(20_000)


def _docx(path):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", os.urandom(20_000))


@pytest.mark.parametrize("name, content, expected", [
    ("report.csv", RANDOM, True), ("notes.TXT", RANDOM[:1500], True), ("report.docx", RANDOM, True), ("photo.jpg", RANDOM, True),
    ("report.csv.locked", RANDOM, True), ("report.docx.id-77.evil", RANDOM, True),
    ("report.csv", TEXT[:8000] + RANDOM[:8000] + TEXT[:8000], True),                # only the middle encrypted
    ("report.csv", TEXT, False), ("report.csv", b"", False), ("report.csv", RANDOM[:500], False),
    ("photo.jpg", JPEG, False), ("keys.pem.txt", base64.b64encode(RANDOM), False),
    ("chinese.txt", "数据安全文件监控系统检测到异常活动请立即检查所有受保护的文件夹并更改密码".encode() * 60, False),
    ("utf16.txt", TEXT.decode().encode("utf-16"), False), ("page.html", b"<p>" + zlib.compress(b"x")[:5] + TEXT, False),
    ("backup.gpg", RANDOM, False), ("data.bin", RANDOM, False), ("noextension", RANDOM, False),
])
def test_what_counts_as_encrypted(tmp_path, name, content, expected):
    path = tmp_path / name
    path.write_bytes(content)
    assert bool(encryption.looks_encrypted(str(path))) == expected


def test_real_office_and_zip_files_are_fine(tmp_path):
    for name in ("real.docx", "real.xlsx", "real.zip"):
        _docx(tmp_path / name)
        assert encryption.looks_encrypted(str(tmp_path / name)) is None
    assert encryption.looks_encrypted(str(tmp_path / "missing.txt")) is None


def test_no_false_alarm_on_this_project():
    """A few hundred real files of many types, including the images and the presentation."""
    judged = 0
    for folder, dirs, files in os.walk(config.BASE_DIR):
        dirs[:] = [d for d in dirs if d not in (".git", "data", "logs", "__pycache__")]
        for name in files:
            path = os.path.join(folder, name)
            assert encryption.looks_encrypted(path) is None, path
            judged += 1
    assert judged > 60


@pytest.fixture
def folder(monkeypatch):
    db.init_db()
    monkeypatch.setattr(policy_engine, "refresh_rules_from_db", lambda: None)
    monkeypatch.setattr(config, "REPEATED_ACCESS_THRESHOLD", 100_000)
    monkeypatch.setattr(config, "MASS_ENCRYPTION_THRESHOLD", 5)
    policy_engine._encrypted.clear()
    root = os.path.realpath(tempfile.mkdtemp(prefix="fg_enc_"))
    for i in range(12):
        with open(os.path.join(root, f"f{i}.csv"), "wb") as fh:
            fh.write(TEXT)
    yield root
    for rule in db.get_folder_locks():
        if rule["locked_at"]:
            folder_lock.unlock(rule["id"], "cleanup")
        folder_lock.remove_rule(rule["id"], "cleanup")
    folder_lock.stop()
    monitor.stop_monitoring()
    policy_engine._encrypted.clear()


def _encrypt(folder, i, rename=True):
    path = os.path.join(folder, f"f{i}.csv")
    with open(path, "wb") as fh:
        fh.write(os.urandom(8000))
    if rename:
        os.rename(path, path + ".locked")


def _alerts(folder, rule, wanted, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        found = [e for e in db.get_events(limit=500, rule_id=rule) if e["file_path"].startswith(folder)]
        if len(found) >= wanted:
            return found
        time.sleep(0.05)
    return found


def test_ransomware_becomes_one_critical_incident(folder):
    monitor.start_monitoring(folder)
    for i in range(4):
        _encrypt(folder, i)
    assert _alerts(folder, "LOOKS_ENCRYPTED", 4)
    time.sleep(0.5)
    assert not _alerts(folder, "MASS_ENCRYPTION", 1, timeout=0.5), "renaming must not count a file twice"
    for i in range(4, 8):
        _encrypt(folder, i)
    alerts = _alerts(folder, "MASS_ENCRYPTION", 4)
    assert alerts and alerts[0]["severity"] == "CRITICAL" and "Possible ransomware" in alerts[0]["reason"]
    time.sleep(0.3)
    incidents = [i for i in db.get_incidents(limit=100) if i["grouping_criteria"] == "looks_encrypted"
                 and (i["primary_entity"] or "").startswith(folder)]
    assert len(incidents) <= 1
    everything = [i for i in db.get_incidents(status="OPEN", limit=200) if i["grouping_criteria"] == "looks_encrypted"]
    assert any(i["severity"] == "CRITICAL" for i in everything)


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root may write to read-only files")
def test_encryption_locks_the_folder_long_before_the_change_limit(folder):
    monitor.start_monitoring(folder)
    folder_lock.start()
    rule_id = folder_lock.add_rule(folder, "on", 10_000, 0, "tester")
    for i in range(6):
        _encrypt(folder, i, rename=False)
    deadline = time.time() + 20
    while time.time() < deadline and not db.get_events(rule_id="FOLDER_LOCK", file_path=folder):    # written once it is done
        time.sleep(0.05)
    rule = db.get_folder_lock(rule_id)
    assert rule["locked_at"] and "look encrypted" in rule["lock_reason"]
    with pytest.raises(PermissionError):
        _encrypt(folder, 9)


def test_ordinary_work_raises_nothing(folder):
    monitor.start_monitoring(folder)
    for i in range(8):
        with open(os.path.join(folder, f"f{i}.csv"), "ab") as fh:
            fh.write(b"one more line\n")
        with open(os.path.join(folder, f"holiday{i}.jpg"), "wb") as fh:
            fh.write(JPEG)
        _docx(os.path.join(folder, f"letter{i}.docx"))
    time.sleep(1.5)
    monitor.drain()
    assert _alerts(folder, "LOOKS_ENCRYPTED", 1, 0.1) == [] and _alerts(folder, "MASS_ENCRYPTION", 1, 0.1) == []
