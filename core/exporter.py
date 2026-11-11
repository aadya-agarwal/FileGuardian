"""
FileGuardian 2.0 – Security Reports & Evidence Exporter
Generates forensic evidence exports in CSV and JSON formats with defense-in-depth
against CSV formula injection, full timestamps, process attribution, and audit details.
"""
import csv
import io
import json
import time
from typing import Any

from database import db
from core import incident_manager

# Characters that trigger formula execution in spreadsheet software
_CSV_INJECTION_CHARS = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(val: Any) -> str:
    """Sanitize cells against CSV Formula Injection."""
    if val is None:
        return ""
    s = str(val)
    if s.startswith(_CSV_INJECTION_CHARS):
        return "'" + s
    return s


def export_events_csv(limit: int = 1000, status: str = None, severity: str = None, rule_id: str = None) -> str:
    events = db.get_events(limit=limit, status=status, severity=severity, rule_id=rule_id)
    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)

    headers = [
        "Event ID", "Timestamp ISO", "File Path", "Operation", "Status", "Severity",
        "Rule ID", "Reason", "PID", "Process Name", "Executable", "User", "UID",
        "Permissions", "Perm Octal", "File Size", "SHA-256", "Attribution Source",
        "Attribution Confidence", "Ack Status", "Ack By"
    ]
    writer.writerow(headers)

    for ev in events:
        ts_iso = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ev["timestamp"]))
        row = [
            sanitize_csv_cell(ev.get("id")),
            sanitize_csv_cell(ts_iso),
            sanitize_csv_cell(ev.get("file_path")),
            sanitize_csv_cell(ev.get("operation")),
            sanitize_csv_cell(ev.get("status")),
            sanitize_csv_cell(ev.get("severity")),
            sanitize_csv_cell(ev.get("rule_id")),
            sanitize_csv_cell(ev.get("reason")),
            sanitize_csv_cell(ev.get("pid")),
            sanitize_csv_cell(ev.get("process_name")),
            sanitize_csv_cell(ev.get("exe")),
            sanitize_csv_cell(ev.get("username")),
            sanitize_csv_cell(ev.get("uid")),
            sanitize_csv_cell(ev.get("permissions")),
            sanitize_csv_cell(ev.get("perm_octal")),
            sanitize_csv_cell(ev.get("file_size")),
            sanitize_csv_cell(ev.get("sha256")),
            sanitize_csv_cell(ev.get("attribution_source")),
            sanitize_csv_cell(ev.get("attribution_confidence")),
            sanitize_csv_cell(ev.get("ack_status")),
            sanitize_csv_cell(ev.get("ack_by")),
        ]
        writer.writerow(row)

    return output.getvalue()


def export_events_json(limit: int = 1000, status: str = None, severity: str = None, rule_id: str = None) -> str:
    events = db.get_events(limit=limit, status=status, severity=severity, rule_id=rule_id)
    payload = {
        "export_timestamp": time.time(),
        "export_date": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        "record_count": len(events),
        "events": events
    }
    return json.dumps(payload, indent=2, default=str)


def export_alerts_csv(limit: int = 500) -> str:
    return export_events_csv(limit=limit, status="SUSPICIOUS")


def export_alerts_json(limit: int = 500) -> str:
    return export_events_json(limit=limit, status="SUSPICIOUS")


def export_incidents_json() -> str:
    incidents = db.get_incidents(limit=200)
    enriched = []
    for inc in incidents:
        detail = incident_manager.get_incident_timeline(inc["incident_id"])
        enriched.append(detail or inc)

    payload = {
        "export_timestamp": time.time(),
        "export_date": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        "total_incidents": len(enriched),
        "incidents": enriched
    }
    return json.dumps(payload, indent=2, default=str)


def export_incidents_csv() -> str:
    incidents = db.get_incidents(limit=200)
    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)

    headers = [
        "Incident ID", "Title", "Severity", "Status", "Created At ISO",
        "Primary Entity", "Grouping Criteria", "Event Count", "Summary"
    ]
    writer.writerow(headers)

    for inc in incidents:
        created_iso = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(inc["created_at"]))
        row = [
            sanitize_csv_cell(inc.get("incident_id")),
            sanitize_csv_cell(inc.get("title")),
            sanitize_csv_cell(inc.get("severity")),
            sanitize_csv_cell(inc.get("status")),
            sanitize_csv_cell(created_iso),
            sanitize_csv_cell(inc.get("primary_entity")),
            sanitize_csv_cell(inc.get("grouping_criteria")),
            sanitize_csv_cell(inc.get("event_count")),
            sanitize_csv_cell(inc.get("summary")),
        ]
        writer.writerow(row)

    return output.getvalue()


def export_fim_json() -> str:
    baseline = db.get_fim_baseline()
    scans = db.get_fim_scans(limit=10)
    payload = {
        "export_timestamp": time.time(),
        "export_date": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        "baseline_count": len(baseline),
        "baseline": baseline,
        "recent_scans": scans
    }
    return json.dumps(payload, indent=2, default=str)


def export_fim_csv() -> str:
    baseline = db.get_fim_baseline()
    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)

    headers = [
        "File Path", "Approved SHA-256", "File Size Bytes", "Permissions Octal",
        "Owner", "Group", "Last Updated ISO", "Updated By"
    ]
    writer.writerow(headers)

    for entry in baseline:
        updated_iso = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(entry.get("updated_at", time.time())))
        row = [
            sanitize_csv_cell(entry.get("file_path")),
            sanitize_csv_cell(entry.get("sha256")),
            sanitize_csv_cell(entry.get("file_size")),
            sanitize_csv_cell(entry.get("perm_octal")),
            sanitize_csv_cell(entry.get("owner")),
            sanitize_csv_cell(entry.get("grp")),
            sanitize_csv_cell(updated_iso),
            sanitize_csv_cell(entry.get("updated_by")),
        ]
        writer.writerow(row)

    return output.getvalue()
