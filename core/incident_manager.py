"""
FileGuardian – Incident Correlation & Timeline Engine
Groups correlated security alerts into evidenced incidents without inventing causal links.
Maintains clear separation between raw observed facts and inferred correlation hypotheses.
"""
import os
import time
import secrets
import logging
from typing import Optional, Dict, Any

import config
from database import db
from core.timefmt import iso_utc

logger = logging.getLogger(__name__)

# Process names that carry no identity and must never be used to group incidents
_UNATTRIBUTED = {"", "unknown", "unattributed", "exited", "access-denied", None}


_ENCRYPTION_RULES = ("MASS_ENCRYPTION", "LOOKS_ENCRYPTED")


def _generate_incident_id() -> str:
    """
    INC-7KQ2-M9XD: random, and easy to read out. It holds no date: that would be the server's,
    which contradicts the local time shown next to it. Letters and digits that look alike
    (0/O, 1/I/L) are left out.
    """
    code = "".join(secrets.choice("23456789ABCDEFGHJKMNPQRSTUVWXYZ") for _ in range(8))
    return f"INC-{code[:4]}-{code[4:]}"


def process_event_for_incidents(ev: dict) -> Optional[str]:
    """
    Evaluate if a suspicious event should be added to an existing incident
    or create a new incident based on strict evidentiary criteria:
    - Same file under attack within correlation window
    - FIM integrity violations (automatic high-priority incident)
    - Repeated-access bursts
    - Multiple unauthorized actions by same process/user
    """
    if ev.get("status") != "SUSPICIOUS":
        return None

    event_id = ev.get("id")
    if not event_id:
        return None

    path = ev.get("file_path", "")
    rule_id = ev.get("rule_id", "UNKNOWN")
    severity = ev.get("severity", "MEDIUM")
    process_name = ev.get("process_name", "unknown")
    username = ev.get("username", "unknown")
    now = ev.get("timestamp", time.time())

    window = config.INCIDENT_CORRELATION_WINDOW
    matched_inc_id = None

    # Criteria 1: an open incident about the same targeted file
    for inc in db.get_incidents(status="OPEN", limit=50):
        if (now - inc["updated_at"]) <= window and inc["primary_entity"] == path:
            matched_inc_id = inc["incident_id"]
            break

    # All files that look encrypted at about the same time are one attack
    if not matched_inc_id and rule_id in _ENCRYPTION_RULES:
        matched_inc_id = next((inc["incident_id"] for inc in db.get_incidents(status="OPEN", limit=50)
                               if now - inc["updated_at"] <= window and inc["grouping_criteria"] == "looks_encrypted"), None)

    # Criteria 2: the same process, or one with the same parent, already caused another open incident
    # (not for encryption: ransomware must not disappear under the title of something smaller it did before)
    if not matched_inc_id and ev.get("pid") and process_name not in _UNATTRIBUTED and rule_id not in _ENCRYPTION_RULES:
        matched_inc_id = db.find_open_incident_for_process(ev["pid"], ev.get("ppid"), since=now - window)

    if matched_inc_id:
        # Link to existing incident
        db.link_event_to_incident(matched_inc_id, event_id)
        # Escalate severity if incoming event is higher
        sev_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
        inc_detail = db.get_incident_detail(matched_inc_id)
        if inc_detail:
            cur_sev = inc_detail.get("severity", "LOW")
            if sev_rank.get(severity, 0) > sev_rank.get(cur_sev, 0):
                with db.get_write_db() as conn:
                    conn.execute("UPDATE incidents SET severity=? WHERE incident_id=?", (severity, matched_inc_id))
        logger.info("Correlated event #%s into incident %s (Target: %s)", event_id, matched_inc_id, path)
        return matched_inc_id

    # Create new incident based on policy trigger
    grouping_criteria = "single_anomaly"
    if rule_id.startswith("FIM_"):
        title = f"Integrity Breach Detected: {os.path.basename(path) or path}"
        grouping_criteria = "file_integrity_violation"
        summary = f"Cryptographic baseline anomaly ({rule_id}) detected on {path}."
    elif rule_id == "REPEATED_ACCESS":
        title = f"Burst of Changes: {os.path.basename(path) or path}"
        grouping_criteria = "repeated_access_threshold"
        summary = f"Rapid burst of changes exceeding the configured threshold on {path}."
    elif rule_id == "SENSITIVE_EXT":
        title = f"Sensitive Credential File Activity: {os.path.basename(path) or path}"
        grouping_criteria = "sensitive_file_access"
        by = "" if username in ("unknown", None) else f" by user {username}"
        summary = f"Sensitive file type created, changed or deleted ({path}){by}."
    elif rule_id in ("PROTECTED_DELETE", "PROTECTED_MODIFY"):
        title = f"Protected Resource Violation: {os.path.basename(path) or path}"
        grouping_criteria = "protected_resource_policy"
        summary = f"Violation of protected path policy ({rule_id}) on {path}."
    elif rule_id in _ENCRYPTION_RULES:
        title = f"Files Look Encrypted: {os.path.basename(os.path.dirname(path)) or path}"
        grouping_criteria = "looks_encrypted"
        summary = f"Files are turning into what looks like encrypted data, as ransomware does. First seen: {path}."
    elif rule_id == "LOG_TAMPERED":
        title = "FileGuardian's History Was Tampered With"
        grouping_criteria = "log_integrity"
        summary = f"{ev.get('reason')}"
    elif rule_id == "FOLDER_LOCK":
        title = f"Folder Lock: {os.path.basename(path) or path}"
        grouping_criteria = "folder_lock"
        summary = f"{ev.get('reason')} ({path})."
    else:
        title = f"Security Policy Alert: {rule_id}"
        grouping_criteria = "security_rule_trigger"
        summary = f"Event triggered policy rule {rule_id} on {path}."

    inc_id = _generate_incident_id()
    new_inc = {
        "incident_id": inc_id,
        "title": title,
        "severity": severity,
        "status": "OPEN",
        "created_at": now,
        "updated_at": now,
        "primary_entity": path if path else process_name,
        "grouping_criteria": grouping_criteria,
        "event_count": 1,
        "summary": summary,
    }
    db.create_incident(new_inc)
    db.link_event_to_incident(inc_id, event_id)
    logger.info("Created incident %s for event #%s (Rule: %s)", inc_id, event_id, rule_id)
    return inc_id


def get_incident_timeline(incident_id: str) -> Optional[Dict[str, Any]]:
    """
    Retrieve incident detail with chronological timeline and clear distinction
    between observed facts and correlation inference.
    """
    detail = db.get_incident_detail(incident_id)
    if not detail:
        return None

    # Enrich events with observed fact breakdown
    timeline = []
    for ev in detail.get("events", []):
        timeline.append({
            "event_id": ev["id"],
            "timestamp": ev["timestamp"],
            "formatted_time": iso_utc(ev["timestamp"]),
            "operation": ev["operation"],
            "file_path": ev["file_path"],
            "status": ev["status"],
            "severity": ev["severity"],
            "rule_id": ev["rule_id"],
            "reason": ev["reason"],
            # Observed facts
            "observed_facts": {
                "pid": ev["pid"],
                "process_name": ev["process_name"],
                "exe": ev["exe"],
                "username": ev["username"],
                "uid": ev["uid"],
                "permissions": ev["permissions"],
                "perm_octal": ev["perm_octal"],
                "file_size": ev["file_size"],
                "attribution_source": ev["attribution_source"],
                "attribution_confidence": ev["attribution_confidence"],
                "sha256": ev.get("sha256"),
            },
            # Correlation inference
            "inferred_relationship": {
                "grouping_basis": detail["grouping_criteria"],
                "incident_severity": detail["severity"],
            }
        })

    detail["timeline"] = timeline
    return detail
