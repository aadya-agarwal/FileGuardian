"""
FileGuardian – Live demo scenario (FILEGUARDIAN_DEMO_MODE=1)

A hosted demo has nobody touching files on the server, so the dashboard would be
empty. This module plays a scripted, endlessly repeating scenario of *real*
filesystem operations inside a sandbox folder (the watch directory). Nothing is
injected into the database: every event shown is captured by the normal
watchdog -> policy -> FIM -> incident pipeline, exactly as in production.

The scenario covers each detection type:
  normal edits, new files, sensitive key files, bursts of writes (repeated access),
  world-writable permissions (Linux), tampering with an integrity-baselined
  config file, and deletion of a protected file.

It also keeps the demo bounded: the sandbox folder never grows, and old
database rows are pruned so a long-running free-tier instance stays small.
"""
import os
import time
import logging
import threading

import config
from database import db

logger = logging.getLogger(__name__)

_stop = threading.Event()
_thread = None

STEP_DELAY = float(os.environ.get("FILEGUARDIAN_DEMO_STEP_SECS", "4"))
KEEP_EVENTS = int(os.environ.get("FILEGUARDIAN_DEMO_KEEP_EVENTS", "2000"))

_ORIGINAL_CONF = (
    "# Production service configuration\n"
    "listen_port = 8443\n"
    "tls_required = true\n"
    "admin_users = ops-team\n"
)
_TAMPERED_CONF = _ORIGINAL_CONF.replace("tls_required = true", "tls_required = false") + "admin_users = intruder\n"


def _paths(root: str) -> dict:
    return {
        "notes":     os.path.join(root, "docs", "meeting_notes.txt"),
        "report":    os.path.join(root, "docs", "quarterly_report.txt"),
        "conf":      os.path.join(root, "config", "service.conf"),
        "payroll":   os.path.join(root, "finance", "payroll.csv"),
        "key":       os.path.join(root, "secrets", "deploy.key"),
        "access":    os.path.join(root, "app", "access_history.txt"),
        "script":    os.path.join(root, "app", "backup.sh"),
    }


def _write(path: str, text: str, mode: str = "w") -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, mode, encoding="utf-8") as fh:
        fh.write(text)


def prepare_sandbox(root: str) -> dict:
    """Create the sandbox files, baseline the config folder and protect payroll.csv."""
    p = _paths(root)
    _write(p["notes"], "Weekly sync notes\n")
    _write(p["report"], "Q3 revenue summary\n")
    _write(p["conf"], _ORIGINAL_CONF)
    _write(p["payroll"], "employee,salary\nA. Example,100\n")
    _write(p["access"], "")
    _write(p["script"], "#!/bin/sh\necho backup\n")
    try:
        os.chmod(p["script"], 0o755)
    except OSError:
        pass

    from core import fim
    fim.add_to_baseline(os.path.dirname(p["conf"]), admin_user="demo-setup")

    protected = set(config.PROTECTED_FILES) | {p["payroll"]}
    config.PROTECTED_FILES = sorted(protected)
    db.set_policy_config("protected_files", config.PROTECTED_FILES, user="demo-setup",
                         reason="Demo: payroll.csv is a protected file")
    return p


def _scenario(p: dict):
    """Yield (description, action) pairs; each action performs one real file operation."""
    def append_notes():
        _write(p["notes"], f"- action item recorded at {time.strftime('%H:%M:%S')}\n", "a")

    def edit_report():
        _write(p["report"], f"Q3 revenue summary (revised {time.strftime('%H:%M:%S')})\n")

    def tamper_conf():
        _write(p["conf"], _TAMPERED_CONF)

    def restore_conf():
        _write(p["conf"], _ORIGINAL_CONF)

    def drop_key():
        _write(p["key"], "-----BEGIN OPENSSH PRIVATE KEY-----\n(demo placeholder)\n-----END OPENSSH PRIVATE KEY-----\n")

    def remove_key():
        if os.path.exists(p["key"]):
            os.remove(p["key"])

    def burst_access():
        for i in range(14):
            _write(p["access"], f"read #{i}\n", "a")
            time.sleep(0.05)

    def truncate_access():
        _write(p["access"], "")

    def world_writable():
        if config.POSIX_PERMISSIONS:
            os.chmod(p["script"], 0o777)
            _write(p["script"], "# modified\n", "a")

    def fix_permissions():
        if config.POSIX_PERMISSIONS:
            os.chmod(p["script"], 0o755)
        _write(p["script"], "#!/bin/sh\necho backup\n")

    def delete_payroll():
        if os.path.exists(p["payroll"]):
            os.remove(p["payroll"])

    def restore_payroll():
        _write(p["payroll"], "employee,salary\nA. Example,100\n")

    return [
        ("Routine edit of meeting notes", append_notes),
        ("Integrity breach: service.conf tampered (TLS disabled, admin added)", tamper_conf),
        ("Routine report revision", edit_report),
        ("Private key file dropped into secrets/", drop_key),
        ("Burst of reads/writes on access history", burst_access),
        ("Backup script made world-writable", world_writable),
        ("Protected payroll.csv deleted", delete_payroll),
        ("Cleanup: config restored to approved baseline", restore_conf),
        ("Cleanup: key removed", remove_key),
        ("Cleanup: permissions fixed", fix_permissions),
        ("Cleanup: payroll restored", restore_payroll),
        ("Cleanup: access history rotated", truncate_access),
    ]


def _loop(root: str):
    p = prepare_sandbox(root)
    steps = _scenario(p)
    cycle = 0
    while not _stop.is_set():
        cycle += 1
        for desc, action in steps:
            if _stop.is_set():
                return
            try:
                action()
                logger.info("[demo] %s", desc)
            except Exception as exc:
                logger.warning("[demo] step failed (%s): %s", desc, exc)
            _stop.wait(STEP_DELAY)
        try:
            db.prune_old_data(keep_events=KEEP_EVENTS)
        except Exception as exc:
            logger.warning("[demo] prune failed: %s", exc)


def start(root: str) -> None:
    global _thread
    if _thread and _thread.is_alive():
        return
    _stop.clear()
    _thread = threading.Thread(target=_loop, args=(root,), daemon=True, name="demo-scenario")
    _thread.start()
    logger.info("Demo scenario running in %s (step every %.1fs)", root, STEP_DELAY)


def stop() -> None:
    _stop.set()
