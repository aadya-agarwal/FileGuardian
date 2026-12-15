"""
FileGuardian – Live demo scenario (FILEGUARDIAN_DEMO_MODE=1)

A hosted demo has nobody touching files on the server, so the dashboard would be
empty. This module plays a scripted, endlessly repeating scenario of *real*
filesystem operations inside a sandbox folder (the watch directory). Nothing is
injected into the database: every event shown is captured by the normal
watchdog -> policy -> FIM -> incident pipeline, exactly as in production.

The scenario covers each detection type:
  normal edits, new files, sensitive key files, bursts of writes to one file,
  world-writable permissions (Linux), tampering with an integrity-baselined
  config file, and deletion of a protected file.

Visitors can also launch any of those attacks themselves from a fixed catalogue
(see ATTACKS / simulate). They choose an attack by name only, never a path or a
parameter, and each attack is undone automatically a few seconds later.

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
CLEANUP_DELAY = 6.0   # seconds before a visitor-triggered attack is undone

_ORIGINAL_CONF = (
    "# Production service configuration\n"
    "listen_port = 8443\n"
    "tls_required = true\n"
    "admin_users = ops-team\n"
)
_TAMPERED_CONF = _ORIGINAL_CONF.replace("tls_required = true", "tls_required = false") + "admin_users = intruder\n"

_fs_lock = threading.Lock()                 # serialises scenario steps and visitor attacks
_state = {"paths": None, "actions": None}   # set once the sandbox is prepared


def _paths(root: str) -> dict:
    return {
        "notes":     os.path.join(root, "docs", "meeting_notes.txt"),
        "report":    os.path.join(root, "docs", "quarterly_report.txt"),
        "conf":      os.path.join(root, "config", "service.conf"),
        "payroll":   os.path.join(root, "finance", "payroll.csv"),
        "key":       os.path.join(root, "secrets", "deploy.key"),
        "access":    os.path.join(root, "app", "access_history.txt"),
        "script":    os.path.join(root, "app", "backup.sh"),
        "customer":  os.path.join(root, "customers", "region_6.csv"),
    }


def _customer_files(p: dict) -> list:
    return [p["customer"].replace("region_6", f"region_{n}") for n in range(1, 7)]


def _customer_text(path: str) -> str:
    region = os.path.basename(path)[:-4]
    return "customer,region,balance\n" + "".join(f"Example customer {i},{region},{i * 37 % 900}\n" for i in range(60))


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
    for path in _customer_files(p):
        _write(path, _customer_text(path))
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
    _state["paths"], _state["actions"] = p, _actions(p)
    return p


def _actions(p: dict) -> dict:
    """Named real file operations on the sandbox, shared by the loop and visitor attacks."""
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
            _write(p["access"], f"entry #{i}\n", "a")
            time.sleep(0.05)

    def encrypt_customers():
        for path in _customer_files(p):
            with open(path, "wb") as fh:
                fh.write(os.urandom(4096))          # what encrypted data looks like; nothing is lost
            time.sleep(0.05)

    def restore_customers():
        for path in _customer_files(p):
            _write(path, _customer_text(path))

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

    return {
        "append_notes": append_notes, "edit_report": edit_report,
        "tamper_conf": tamper_conf, "restore_conf": restore_conf,
        "drop_key": drop_key, "remove_key": remove_key,
        "burst_access": burst_access, "truncate_access": truncate_access,
        "world_writable": world_writable, "fix_permissions": fix_permissions,
        "encrypt_customers": encrypt_customers, "restore_customers": restore_customers,
        "delete_payroll": delete_payroll, "restore_payroll": restore_payroll,
    }


def _scenario(p: dict):
    """(description, action) pairs for the self-playing loop."""
    a = _actions(p)
    return [
        ("Routine edit of meeting notes", a["append_notes"]),
        ("Integrity breach: service.conf tampered (TLS disabled, admin added)", a["tamper_conf"]),
        ("Routine report revision", a["edit_report"]),
        ("Private key file dropped into secrets/", a["drop_key"]),
        ("Burst of writes to one file", a["burst_access"]),
        ("Backup script made world-writable", a["world_writable"]),
        ("Protected payroll.csv deleted", a["delete_payroll"]),
        ("Ransomware: customer files turned into random data", a["encrypt_customers"]),
        ("Cleanup: config restored to approved baseline", a["restore_conf"]),
        ("Cleanup: customer files restored", a["restore_customers"]),
        ("Cleanup: key removed", a["remove_key"]),
        ("Cleanup: permissions fixed", a["fix_permissions"]),
        ("Cleanup: payroll restored", a["restore_payroll"]),
        ("Cleanup: access history rotated", a["truncate_access"]),
    ]


# ─── Visitor-triggered attacks ────────────────────────────────────────────────

ATTACKS = {
    "ransomware": {
        "label": "Act like ransomware",
        "detail": "Overwrites six customer files with random data, which is what encrypted files look like.",
        "action": "encrypt_customers", "cleanup": "restore_customers",
        "rule": "MASS_ENCRYPTION", "file": "customer",
    },
    "tamper_config": {
        "label": "Tamper with a config file",
        "detail": "Disables TLS and adds an admin user in config/service.conf, which has an approved SHA-256 baseline.",
        "action": "tamper_conf", "cleanup": "restore_conf",
        "rule": "FIM_HASH_MISMATCH", "file": "conf",
    },
    "drop_key": {
        "label": "Drop a private key",
        "detail": "Writes secrets/deploy.key, a credential file type that should never appear unexpectedly.",
        "action": "drop_key", "cleanup": "remove_key",
        "rule": "SENSITIVE_EXT", "file": "key",
    },
    "delete_payroll": {
        "label": "Delete a protected file",
        "detail": "Removes finance/payroll.csv, which is on the protected-files list.",
        "action": "delete_payroll", "cleanup": "restore_payroll",
        "rule": "PROTECTED_DELETE", "file": "payroll",
    },
    "burst_access": {
        "label": "Hammer a file",
        "detail": "Writes app/access_history.txt 14 times in under a second, like malware or a runaway script rewriting it in a loop.",
        "action": "burst_access", "cleanup": "truncate_access",
        "rule": "REPEATED_ACCESS", "file": "access",
    },
    "world_writable": {
        "label": "Make a script world-writable",
        "detail": "chmod 777 on app/backup.sh, so any user could change what the backup job runs.",
        "action": "world_writable", "cleanup": "fix_permissions",
        "rule": "PERMISSION_DRIFT", "file": "script", "posix_only": True,
    },
}


class AttackUnavailable(Exception):
    pass


def available_attacks() -> list:
    """Public catalogue for the UI: ids, labels and expected rules, no paths or internals."""
    return [
        {"id": key, "label": a["label"], "detail": a["detail"], "rule": a["rule"]}
        for key, a in ATTACKS.items()
        if not (a.get("posix_only") and not config.POSIX_PERMISSIONS)
    ]


def simulate(attack_id: str) -> dict:
    """Run one catalogued attack now and schedule its cleanup. Raises AttackUnavailable."""
    spec = ATTACKS.get(attack_id)
    if spec is None or (spec.get("posix_only") and not config.POSIX_PERMISSIONS):
        raise AttackUnavailable(f"unknown attack '{attack_id}'")
    actions = _state["actions"]
    if actions is None:
        raise AttackUnavailable("the demo sandbox is not running")

    with _fs_lock:
        if attack_id == "delete_payroll" and not os.path.exists(_state["paths"]["payroll"]):
            # The scenario, or another visitor, deleted it moments ago: without putting it
            # back this attack would do nothing and never be "caught".
            actions["restore_payroll"]()
            time.sleep(0.3)                 # let the watcher see it as its own change
        started = time.time()
        actions[spec["action"]]()
    logger.info("[demo] visitor attack: %s", attack_id)

    def _cleanup():
        with _fs_lock:
            try:
                actions[spec["cleanup"]]()
            except Exception as exc:
                logger.warning("[demo] cleanup for %s failed: %s", attack_id, exc)

    timer = threading.Timer(CLEANUP_DELAY, _cleanup)
    timer.daemon = True
    timer.start()
    return {"attack": attack_id, "rule": spec["rule"],
            "file_path": _state["paths"][spec["file"]], "started_at": started}


# ─── Self-playing loop ────────────────────────────────────────────────────────

def _loop(root: str):
    p = prepare_sandbox(root)
    steps = _scenario(p)
    while not _stop.is_set():
        for desc, action in steps:
            if _stop.is_set():
                return
            try:
                with _fs_lock:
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
