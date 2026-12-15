"""
FileGuardian – Policy / Suspicious-Access Detection Engine
Rule-based, transparent security evaluation.

Each rule is a pure function (event dict) → (severity, reason, rule_id) or None.
Rules and configurations are loaded from SQLite at startup and dynamically refreshed
when configuration updates occur.
"""
import os
import time
import logging
import threading
from collections import OrderedDict
from typing import Optional, Tuple, Set

import config
from core.encryption import original_name
from core.process_attribution import record_access

logger = logging.getLogger(__name__)

# Severity levels
SEV_LOW      = "LOW"
SEV_MEDIUM   = "MEDIUM"
SEV_HIGH     = "HIGH"
SEV_CRITICAL = "CRITICAL"


# ─── Rule registry ───────────────────────────────────────────────────────────
# Each rule declares its ID explicitly. (Previously the ID was parsed from the
# docstring, so editing a docstring silently disabled the rule.)

ALL_RULES: list = []   # list of (rule_id, function), evaluated in registration order


def rule(rule_id: str):
    def register(fn):
        fn.rule_id = rule_id
        ALL_RULES.append((rule_id, fn))
        return fn
    return register


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))     # Windows file names ignore case


def _covering_entries(path: str) -> Set[str]:
    """Entries of the protected-files list that cover path (the file itself or a folder above it)."""
    if not path:
        return set()
    target = _norm(path)
    return {p for p in map(_norm, config.PROTECTED_FILES) if target == p or target.startswith(p + os.sep)}


def _is_protected(path: str) -> bool:
    """True if path is in the protected-files list."""
    return bool(_covering_entries(path))


def leaves_protection(old_path: str, new_path: str) -> bool:
    """
    Does renaming old_path to new_path take it out of a protected entry? A rename inside
    a protected folder does not: that is how editors save, and the new name is flagged
    as a change anyway.
    """
    return bool(_covering_entries(old_path) - _covering_entries(new_path))


def loses_sensitive_extension(old_path: str, new_path: str) -> bool:
    return _has_sensitive_ext(old_path) and not _has_sensitive_ext(new_path)


def protected_entries_under(folder: str) -> list:
    """Protected files and folders located somewhere below folder."""
    prefix = _norm(folder) + os.sep
    return [os.path.abspath(p) for p in config.PROTECTED_FILES if _norm(p).startswith(prefix)]


def is_busy_file(path: str) -> bool:
    """A log or database, see config.BUSY_FILE_SUFFIXES."""
    return path.lower().endswith(config.BUSY_FILE_SUFFIXES)


def _has_sensitive_ext(path: str) -> bool:
    if not path:
        return False
    _, ext = os.path.splitext(path)
    return ext.lower() in config.PROTECTED_EXTENSIONS


def _is_authorized_user(username: str, path: str) -> bool:
    if not config.UNAUTHORIZED_USERS:
        return True
    return username not in config.UNAUTHORIZED_USERS


# ─── Individual Rules ─────────────────────────────────────────────────────────

@rule("PROTECTED_DELETE")
def rule_protected_delete(ev: dict) -> Optional[Tuple[str, str, str]]:
    """PROTECTED_DELETE: Protected file was deleted, or renamed or moved to another name."""
    moved_to = ev.get("moved_to")
    if (ev.get("operation") == "DELETE" or moved_to) and _is_protected(ev.get("file_path", "")):
        what = f"renamed or moved away: {ev['file_path']} -> {moved_to}" if moved_to else f"deleted: {ev['file_path']}"
        return (SEV_CRITICAL, f"Protected file {what}", "PROTECTED_DELETE")
    return None


@rule("PROTECTED_MODIFY")
def rule_protected_modify(ev: dict) -> Optional[Tuple[str, str, str]]:
    """
    PROTECTED_MODIFY: A protected file was changed.
    Flagged unless the change provably came from a process on the approved list. With
    no list configured every change is flagged: being on the protected list is enough.
    RENAME is included because many editors save by renaming a temporary file over
    the original.
    """
    path = ev.get("file_path", "")
    if ev.get("operation") not in ("MODIFY", "WRITE", "CREATE", "RENAME") or not _is_protected(path):
        return None
    proc = ev.get("process_name") or "unknown"
    # A full path is the safer entry: any program can be given the name "backup"
    exe = _norm(ev["exe"]) if ev.get("exe") else None
    if any(_norm(p) == exe if os.path.isabs(p) else p == proc for p in config.APPROVED_PROCESSES):
        return None
    if not config.APPROVED_PROCESSES:
        reason = f"Protected file changed: {path}"
    elif proc in ("unattributed", "unknown", "exited", "access-denied"):
        reason = f"Protected file changed by a process that could not be identified: {path}"
    else:
        reason = f"Unapproved process '{proc}' changed protected file: {path}"
    return (SEV_HIGH, reason, "PROTECTED_MODIFY")


@rule("REPEATED_ACCESS")
def rule_repeated_access(ev: dict) -> Optional[Tuple[str, str, str]]:
    """REPEATED_ACCESS: One file changed too often. Counts changes only; reads are not visible to FileGuardian."""
    path = ev.get("file_path", "")
    if is_busy_file(path):
        return None
    inc  = ev.get("access_count", 1)
    count = record_access(path, count=inc)
    threshold = config.REPEATED_ACCESS_THRESHOLD
    if count >= threshold:
        return (SEV_MEDIUM,
                f"Repeated changes: {count} change events in last 60s (threshold={threshold}): {path}",
                "REPEATED_ACCESS")
    return None


@rule("PERM_CHANGE")
def rule_perm_change(ev: dict) -> Optional[Tuple[str, str, str]]:
    """PERM_CHANGE: File permission/attribute changed."""
    if ev.get("operation") in ("CHMOD", "ATTRIB", "MOVED_TO", "MOVED_FROM"):
        return (SEV_MEDIUM,
                f"Permission/attribute change detected on: {ev.get('file_path')}",
                "PERM_CHANGE")
    return None


@rule("SENSITIVE_EXT")
def rule_sensitive_extension(ev: dict) -> Optional[Tuple[str, str, str]]:
    """SENSITIVE_EXT: A file with a sensitive extension was created, changed or deleted."""
    if _has_sensitive_ext(ev.get("file_path", "")):
        if ev.get("moved_to"):
            return (SEV_HIGH,
                    f"Sensitive file type renamed to a different type: {ev['file_path']} -> {ev['moved_to']}",
                    "SENSITIVE_EXT")
        return (SEV_HIGH,
                f"Sensitive file type created, changed or deleted: {ev.get('file_path')}",
                "SENSITIVE_EXT")
    return None


@rule("UNAUTHORIZED_USER")
def rule_unauthorized_user(ev: dict) -> Optional[Tuple[str, str, str]]:
    """UNAUTHORIZED_USER: A blocklisted user changed a protected file (needs a known user)."""
    path = ev.get("file_path", "")
    user = ev.get("username", "unknown")
    if _is_protected(path) and not _is_authorized_user(user, path):
        return (SEV_HIGH,
                f"Unauthorized user '{user}' changed protected file: {path}",
                "UNAUTHORIZED_USER")
    return None


_encrypted_lock = threading.Lock()
_encrypted: "OrderedDict[str, float]" = OrderedDict()      # files that looked encrypted -> when
ENCRYPTION_WINDOW_SECS = 60.0


def _count_encrypted(path: str) -> int:
    """How many different files looked encrypted in the last minute, this one included."""
    key, now = _norm(original_name(path)), time.monotonic()      # x.docx, then x.docx.locked: one file
    with _encrypted_lock:
        _encrypted.pop(key, None)
        _encrypted[key] = now
        while next(iter(_encrypted.values())) < now - ENCRYPTION_WINDOW_SECS or len(_encrypted) > 100_000:
            _encrypted.popitem(last=False)
        return len(_encrypted)


@rule("MASS_ENCRYPTION")
def rule_mass_encryption(ev: dict) -> Optional[Tuple[str, str, str]]:
    """MASS_ENCRYPTION: Several files turned into what looks like encrypted data: ransomware at work."""
    if not ev.get("looks_encrypted"):
        return None
    count = _count_encrypted(ev["file_path"])
    if count < config.MASS_ENCRYPTION_THRESHOLD:
        return None
    ev["mass_encryption"] = count             # also when another rule gives the alert its name
    return (SEV_CRITICAL,
            f"Possible ransomware: {count} files look encrypted within 60 s. This one is {ev['looks_encrypted']}: {ev['file_path']}",
            "MASS_ENCRYPTION")


@rule("LOOKS_ENCRYPTED")
def rule_looks_encrypted(ev: dict) -> Optional[Tuple[str, str, str]]:
    """LOOKS_ENCRYPTED: A file's content no longer fits its name and looks encrypted."""
    if ev.get("looks_encrypted"):
        return (SEV_HIGH, f"File looks encrypted, {ev['looks_encrypted']}: {ev['file_path']}", "LOOKS_ENCRYPTED")
    return None


@rule("FIM_HASH_MISMATCH")
def rule_fim_hash_mismatch(ev: dict) -> Optional[Tuple[str, str, str]]:
    """FIM_HASH_MISMATCH: SHA-256 hash does not match approved baseline."""
    if ev.get("fim_anomaly") == "HASH_MISMATCH":
        prev = ev.get("prev_sha256") or ""
        curr = ev.get("sha256") or ""
        p_str = f" (baseline={prev[:10]}..., current={curr[:10]}...)" if prev and curr else ""
        return (SEV_CRITICAL,
                f"File integrity violation: Hash mismatch on {ev.get('file_path')}{p_str}",
                "FIM_HASH_MISMATCH")
    return None


@rule("FIM_FILE_DELETED")
def rule_fim_file_deleted(ev: dict) -> Optional[Tuple[str, str, str]]:
    """FIM_FILE_DELETED: Monitored baseline file was deleted, or renamed or moved to another name."""
    if ev.get("fim_anomaly") == "FILE_DELETED":
        moved_to = ev.get("moved_to")
        what = (f"renamed or moved away: {ev.get('file_path')} -> {moved_to}" if moved_to
                else f"deleted: {ev.get('file_path')}")
        return (SEV_CRITICAL,
                f"File integrity violation: Approved baseline file was {what}",
                "FIM_FILE_DELETED")
    return None


@rule("FIM_METADATA_DRIFT")
def rule_fim_metadata_drift(ev: dict) -> Optional[Tuple[str, str, str]]:
    """FIM_METADATA_DRIFT: Monitored file permissions or owner drifted from baseline."""
    if ev.get("fim_anomaly") == "METADATA_DRIFT":
        reason = ev.get("fim_reason") or f"Permission/ownership drift on {ev.get('file_path')}"
        return (SEV_HIGH, reason, "FIM_METADATA_DRIFT")
    return None


@rule("PERMISSION_DRIFT")
def rule_permission_drift(ev: dict) -> Optional[Tuple[str, str, str]]:
    """PERMISSION_DRIFT: Overly permissive or world-writable mode detected."""
    if not config.POSIX_PERMISSIONS:
        return None   # Windows reports a synthetic 0o666 for every writable file
    octal = str(ev.get("perm_octal") or "")
    try:
        mode = int(octal, 8)
    except ValueError:
        return None
    if mode & 0o002:   # "other" write bit set => world-writable
        return (SEV_HIGH,
                f"Overly permissive / world-writable permissions ({octal}) on: {ev.get('file_path')}",
                "PERMISSION_DRIFT")
    return None


# Enabled state cache (refreshed from DB)
_enabled_rules: Set[str] = {
    "PROTECTED_DELETE", "PROTECTED_MODIFY", "REPEATED_ACCESS",
    "PERM_CHANGE", "SENSITIVE_EXT", "UNAUTHORIZED_USER",
    "FIM_HASH_MISMATCH", "FIM_FILE_DELETED", "FIM_METADATA_DRIFT",
    "PERMISSION_DRIFT", "MASS_ENCRYPTION", "LOOKS_ENCRYPTED",
}


def refresh_rules_from_db():
    """Reload which rules are enabled and their thresholds/settings from database."""
    global _enabled_rules
    try:
        from database.db import get_policy_rules, get_policy_config
        rows = get_policy_rules()
        _enabled_rules = {r["rule_id"] for r in rows if r["enabled"]}
        for r in rows:
            if r["rule_id"] == "REPEATED_ACCESS" and r.get("threshold"):
                config.REPEATED_ACCESS_THRESHOLD = int(r["threshold"])
            if r["rule_id"] == "MASS_ENCRYPTION" and r.get("threshold"):
                config.MASS_ENCRYPTION_THRESHOLD = int(r["threshold"])

        # Also load dynamic policy configs
        p_cfg = get_policy_config()
        if "repeated_access_threshold" in p_cfg:
            config.REPEATED_ACCESS_THRESHOLD = int(p_cfg["repeated_access_threshold"])
        if "protected_files" in p_cfg and isinstance(p_cfg["protected_files"], list):
            config.PROTECTED_FILES = p_cfg["protected_files"]
        if "protected_extensions" in p_cfg and isinstance(p_cfg["protected_extensions"], list):
            config.PROTECTED_EXTENSIONS = p_cfg["protected_extensions"]
        if "approved_processes" in p_cfg and isinstance(p_cfg["approved_processes"], list):
            config.APPROVED_PROCESSES = p_cfg["approved_processes"]
        if "unauthorized_users" in p_cfg and isinstance(p_cfg["unauthorized_users"], list):
            config.UNAUTHORIZED_USERS = p_cfg["unauthorized_users"]
    except Exception as exc:
        logger.warning("Could not refresh policy rules: %s", exc)


# ─── Main Evaluate Function ───────────────────────────────────────────────────

def evaluate_event(ev: dict) -> dict:
    """
    Evaluate all enabled rules against the event.
    Returns the event dict enriched with status/severity/reason/rule_id.
    """
    ev.setdefault("status",   "NORMAL")
    ev.setdefault("severity", "LOW")
    ev.setdefault("reason",   None)
    ev.setdefault("rule_id",  None)

    highest_sev    = None
    highest_reason = None
    highest_rule   = None

    sev_order = {SEV_LOW: 0, SEV_MEDIUM: 1, SEV_HIGH: 2, SEV_CRITICAL: 3}

    for rule_id, rule_fn in ALL_RULES:
        if rule_id not in _enabled_rules:
            continue

        try:
            result = rule_fn(ev)
        except Exception as exc:
            logger.warning("Rule %s raised exception: %s", rule_id, exc)
            continue

        if result is None:
            continue

        sev, reason, r_id = result
        if highest_sev is None or sev_order.get(sev, 0) > sev_order.get(highest_sev, 0):
            highest_sev    = sev
            highest_reason = reason
            highest_rule   = r_id

    if highest_sev is not None:
        ev["status"]   = "SUSPICIOUS"
        ev["severity"] = highest_sev
        ev["reason"]   = highest_reason
        ev["rule_id"]  = highest_rule

    return ev
