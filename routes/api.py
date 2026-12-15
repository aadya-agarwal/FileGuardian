"""
FileGuardian – Flask Routes (API + SSE + FIM + Incidents + Exporter)
"""
import os
import json
import time
import queue
import threading
import logging
from flask import Blueprint, jsonify, request, Response

from database import db
from core import folder_lock, monitor, notify, permission_analyzer, process_attribution, fim, incident_manager, exporter, benchmarking, scan_schedule
from core.policy_engine import refresh_rules_from_db
from core import demo as demo_scenario
from core import auth
from core.paths import monitored_path
from core.ratelimit import SlidingWindowLimiter, client_id
import config

logger = logging.getLogger(__name__)
api_bp = Blueprint("api", __name__, url_prefix="/api")

# ─── SSE event queue ──────────────────────────────────────────────────────────
_sse_queues: list = []
_sse_lock = threading.Lock()

def _sse_broadcast(ev: dict):
    """Push event to all SSE subscribers."""
    payload = json.dumps(ev, default=str)
    with _sse_lock:
        for q in list(_sse_queues):
            try:
                q.put_nowait(payload)
            except queue.Full:
                pass

# Register callback once module is imported
monitor.add_event_callback(_sse_broadcast)


# ─── Input helpers ────────────────────────────────────────────────────────────

INCIDENT_STATUSES = {"OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE", "CLOSED"}
ALERT_STATUSES    = {"UNACKNOWLEDGED", "ACKNOWLEDGED", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"}
MAX_PAGE          = 1000
MAX_BENCHMARK     = 5000


class BadRequest(ValueError):
    pass


@api_bp.errorhandler(BadRequest)
def _bad_request(exc):
    return jsonify({"error": str(exc)}), 400


def _int(value, name: str, default: int, lo: int, hi: int) -> int:
    if value is None or value == "":
        return default
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise BadRequest(f"'{name}' must be an integer") from None
    if not lo <= n <= hi:
        raise BadRequest(f"'{name}' must be between {lo} and {hi}")
    return n


def _arg_int(name: str, default: int, lo: int = 0, hi: int = MAX_PAGE) -> int:
    return _int(request.args.get(name), name, default, lo, hi)


def _require_monitored_path(path: str) -> str:
    """Reject paths outside the monitored folders (see core/paths.py)."""
    if not path:
        raise BadRequest("path required")
    allowed = monitored_path(path)
    if allowed is None:
        raise BadRequest("path is outside the monitored directories")
    return allowed


# ─── SSE Stream ───────────────────────────────────────────────────────────────

SSE_HEARTBEAT_SECS = 15
SSE_HEARTBEAT_DEMO_SECS = 5


@api_bp.route("/stream")
def event_stream():
    """Server-Sent Events endpoint for live dashboard updates."""
    q: queue.Queue = queue.Queue(maxsize=100)
    with _sse_lock:
        # Each open stream holds a server thread; a public demo must not run out of them
        if config.DEMO_MODE and len(_sse_queues) >= config.DEMO_MAX_STREAMS:
            return jsonify({"error": "too many live viewers, the page still refreshes periodically"}), 503
        _sse_queues.append(q)

    # In demo mode streams are recycled; the browser's EventSource reconnects by itself
    deadline = time.monotonic() + config.DEMO_STREAM_SECS if config.DEMO_MODE else None
    # A closed tab is only noticed when the server next writes to it, so the heartbeat
    # interval is how long a dead stream keeps its slot. Shorter in the capped demo.
    heartbeat = SSE_HEARTBEAT_DEMO_SECS if config.DEMO_MODE else SSE_HEARTBEAT_SECS

    def generate():
        try:
            yield "retry: 3000\n\n"
            while deadline is None or time.monotonic() < deadline:
                try:
                    data = q.get(timeout=heartbeat)
                    yield f"data: {data}\n\n"
                except queue.Empty:
                    yield ": heartbeat\n\n"
        except GeneratorExit:
            pass
        finally:
            with _sse_lock:
                try:
                    _sse_queues.remove(q)
                except ValueError:
                    pass

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ─── Stats / Dashboard ────────────────────────────────────────────────────────

@api_bp.route("/stats")
def stats():
    s = db.get_event_stats()
    perf = monitor.get_perf_stats()
    eps  = db.get_events_per_minute()
    fim_entries = len(db.get_fim_baseline())
    incidents = len(db.get_incidents(status="OPEN"))
    return jsonify({
        **s,
        **perf,
        "events_per_minute": eps,
        "fim_baseline_count": fim_entries,
        "open_incidents_count": incidents,
        "locked_folders": folder_lock.locked_count(),
    })


@api_bp.route("/events")
def events():
    limit  = _arg_int("limit", 100)
    offset = _arg_int("offset", 0, hi=10_000_000)
    status = request.args.get("status")
    op     = request.args.get("operation")
    path   = request.args.get("file_path")
    user   = request.args.get("username")
    sev    = request.args.get("severity")
    rule   = request.args.get("rule_id")
    ack    = request.args.get("ack_status")
    evs    = db.get_events(
        limit=limit, offset=offset, status=status, operation=op,
        file_path=path, username=user, severity=sev, rule_id=rule,
        ack_status=ack
    )
    return jsonify(evs)


@api_bp.route("/events/<int:event_id>")
def event_detail(event_id: int):
    row = db.get_event_by_id(event_id)
    if row:
        return jsonify(row)
    return jsonify({"error": "not found"}), 404


@api_bp.route("/alerts")
def alerts():
    limit  = _arg_int("limit", 50)
    offset = _arg_int("offset", 0, hi=10_000_000)
    rule   = request.args.get("rule_id")
    sev    = request.args.get("severity")
    ack    = request.args.get("ack_status")
    evs    = db.get_events(
        limit=limit, offset=offset, status="SUSPICIOUS",
        rule_id=rule, severity=sev, ack_status=ack
    )
    return jsonify(evs)


@api_bp.route("/alerts/<int:event_id>/ack", methods=["POST"])
def acknowledge_alert(event_id: int):
    data = request.get_json(silent=True) or {}
    status = str(data.get("status", "ACKNOWLEDGED")).upper()
    if status not in ALERT_STATUSES:
        raise BadRequest(f"status must be one of {sorted(ALERT_STATUSES)}")
    notes = str(data.get("notes", ""))[:2000]
    user = auth.actor()        # never trust a name sent in the request body
    if db.acknowledge_event(event_id, ack_by=user, status=status, notes=notes):
        return jsonify({"ok": True, "event_id": event_id, "status": status})
    return jsonify({"error": "Acknowledgement failed"}), 500


@api_bp.route("/alerts/history")
def alert_history():
    event_id = request.args.get("event_id", type=int)
    history = db.get_acknowledgement_history(event_id=event_id)
    return jsonify(history)


# ─── File Integrity Monitoring (FIM) ──────────────────────────────────────────

@api_bp.route("/fim/baseline", methods=["GET"])
def get_fim_baseline():
    path = request.args.get("path")
    baseline = db.get_fim_baseline(file_path=path)
    return jsonify(baseline)


@api_bp.route("/fim/baseline/init", methods=["POST"])
def init_fim_baseline():
    data = request.get_json(silent=True) or {}
    path = _require_monitored_path(data.get("path") or monitor.get_watch_dir() or config.DEFAULT_WATCH_DIR)
    recursive = bool(data.get("recursive", True))
    user = auth.actor()        # never trust a name sent in the request body

    result = fim.add_to_baseline(path, admin_user=user, recursive=recursive)
    return jsonify(result)


@api_bp.route("/fim/baseline", methods=["DELETE"])
def delete_fim_baseline():
    data = request.get_json(silent=True) or {}
    path = data.get("path") or request.args.get("path")
    if not path:
        return jsonify({"error": "Path required"}), 400
    user = auth.actor()        # never trust a name sent in the request body
    ok = fim.remove_from_baseline(path, admin_user=user)
    return jsonify({"ok": ok, "path": path})


@api_bp.route("/fim/scan", methods=["POST"])
def run_fim_scan():
    result = fim.run_full_fim_scan()
    return jsonify(result)


@api_bp.route("/fim/scans", methods=["GET"])
def get_fim_scans():
    scans = db.get_fim_scans()
    return jsonify(scans)


# ─── Incidents & Timeline ─────────────────────────────────────────────────────

@api_bp.route("/incidents", methods=["GET"])
def get_incidents():
    status = request.args.get("status")
    severity = request.args.get("severity")
    limit = _arg_int("limit", 50)
    incidents = db.get_incidents(status=status, severity=severity, limit=limit)
    return jsonify(incidents)


@api_bp.route("/incidents/<incident_id>", methods=["GET"])
def get_incident_timeline(incident_id: str):
    timeline = incident_manager.get_incident_timeline(incident_id)
    if timeline:
        return jsonify(timeline)
    return jsonify({"error": "Incident not found"}), 404


@api_bp.route("/incidents/<incident_id>/status", methods=["PUT"])
def update_incident_status(incident_id: str):
    data = request.get_json(silent=True) or {}
    new_status = str(data.get("status", "INVESTIGATING")).upper()
    if new_status not in INCIDENT_STATUSES:
        raise BadRequest(f"status must be one of {sorted(INCIDENT_STATUSES)}")
    ok = db.update_incident_status(incident_id, new_status)
    if ok:
        db.add_policy_audit_log("INCIDENT_STATUS", incident_id, "", new_status, user=auth.actor())
    return jsonify({"ok": ok, "incident_id": incident_id, "status": new_status})


# ─── Evidence & Security Reports Export ───────────────────────────────────────

@api_bp.route("/export/events.csv")
def export_events_csv_route():
    status = request.args.get("status")
    sev = request.args.get("severity")
    csv_data = exporter.export_events_csv(limit=5000, status=status, severity=sev)
    return Response(csv_data, mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=fileguardian_events.csv"})


@api_bp.route("/export/events.json")
def export_events_json_route():
    status = request.args.get("status")
    sev = request.args.get("severity")
    json_data = exporter.export_events_json(limit=5000, status=status, severity=sev)
    return Response(json_data, mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=fileguardian_events.json"})


@api_bp.route("/export/alerts.csv")
def export_alerts_csv_route():
    csv_data = exporter.export_alerts_csv()
    return Response(csv_data, mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=fileguardian_alerts.csv"})


@api_bp.route("/export/alerts.json")
def export_alerts_json_route():
    json_data = exporter.export_alerts_json()
    return Response(json_data, mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=fileguardian_alerts.json"})


@api_bp.route("/export/incidents.csv")
def export_incidents_csv_route():
    csv_data = exporter.export_incidents_csv()
    return Response(csv_data, mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=fileguardian_incidents.csv"})


@api_bp.route("/export/incidents.json")
def export_incidents_json_route():
    json_data = exporter.export_incidents_json()
    return Response(json_data, mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=fileguardian_incidents.json"})


@api_bp.route("/export/fim.csv")
def export_fim_csv_route():
    csv_data = exporter.export_fim_csv()
    return Response(csv_data, mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=fileguardian_fim_baseline.csv"})


@api_bp.route("/export/fim.json")
def export_fim_json_route():
    json_data = exporter.export_fim_json()
    return Response(json_data, mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=fileguardian_fim_baseline.json"})


# ─── Performance & Benchmarks ─────────────────────────────────────────────────

@api_bp.route("/performance")
def performance():
    perf  = monitor.get_perf_stats()
    hist  = db.get_recent_perf(30)
    return jsonify({"current": perf, "history": hist})


@api_bp.route("/benchmark/run", methods=["POST"])
def trigger_benchmark():
    data = request.get_json(silent=True) or {}
    count = _int(data.get("num_events"), "num_events", 100, 1, MAX_BENCHMARK)
    result = benchmarking.run_benchmark(num_events=count)
    return jsonify(result)


# ─── Policy Rules & Configuration ─────────────────────────────────────────────

@api_bp.route("/rules")
def rules():
    return jsonify(db.get_policy_rules())


@api_bp.route("/rules/<rule_id>", methods=["PUT"])
def update_rule(rule_id: str):
    data      = request.get_json(silent=True) or {}
    threshold, enabled = data.get("threshold"), data.get("enabled")
    if threshold is None and enabled is None:
        raise BadRequest("nothing to change: send 'enabled' and/or 'threshold'")
    if enabled is not None:
        enabled = _int(enabled, "enabled", 1, 0, 1)
    if threshold is not None:
        threshold = _int(threshold, "threshold", 10, 1, 100_000)
    db.update_rule(rule_id, enabled, threshold)
    refresh_rules_from_db()
    changes = ", ".join(f"{k}={v}" for k, v in (("enabled", enabled), ("threshold", threshold)) if v is not None)
    db.add_policy_audit_log("RULE_UPDATE", rule_id, "", changes, user=auth.actor())
    return jsonify({"ok": True})


@api_bp.route("/policy/config", methods=["GET"])
def get_policy_config():
    return jsonify(db.get_policy_config())


@api_bp.route("/policy/config", methods=["POST"])
def update_policy_config():
    data = request.get_json(silent=True) or {}
    user = auth.actor()        # the request body's "user" field is ignored
    allowed = {"repeated_access_threshold", "protected_files", "protected_extensions",
               "approved_processes", "unauthorized_users"}
    unknown = set(data) - allowed - {"user"}
    if unknown:
        raise BadRequest(f"unknown policy keys: {sorted(unknown)}")
    for key, val in data.items():
        if key == "user":
            continue
        if key == "repeated_access_threshold":
            val = _int(val, key, 10, 1, 100_000)
        elif key == "protected_files":
            val = _protected_paths(val)
        else:
            val = _text_list(val, key)
        db.set_policy_config(key, val, user=user)
    refresh_rules_from_db()
    return jsonify({"ok": True})


@api_bp.route("/policy/audit", methods=["GET"])
def get_policy_audit():
    limit = _arg_int("limit", 50)
    logs = db.get_policy_audit_logs(limit=limit)
    return jsonify(logs)


# ─── Settings ─────────────────────────────────────────────────────────────────

@api_bp.route("/settings", methods=["GET"])
def get_settings():
    return jsonify({
        "watch_dir":                 monitor.get_watch_dir() or config.DEFAULT_WATCH_DIR,
        "repeated_access_threshold": config.REPEATED_ACCESS_THRESHOLD,
        "protected_files":           config.PROTECTED_FILES,
        "protected_extensions":      config.PROTECTED_EXTENSIONS,
        "approved_processes":        config.APPROVED_PROCESSES,
        "unauthorized_users":        config.UNAUTHORIZED_USERS,
    })


def _text_list(value, name: str) -> list:
    if not (isinstance(value, list) and all(isinstance(v, str) for v in value)):
        raise BadRequest(f"'{name}' must be a list of strings")
    return [v.strip() for v in value if v.strip()]


def _protected_paths(value) -> list:
    """Full paths, each once. Accepts names inside the monitored folder and Windows' quoted "Copy as path"."""
    base = monitor.get_watch_dir() or config.DEFAULT_WATCH_DIR
    paths = {}
    for text in _text_list(value, "protected_files"):
        path = os.path.abspath(os.path.join(base, os.path.expanduser(text.strip('"').strip())))
        if path == os.path.dirname(path):
            raise BadRequest("a whole drive cannot be protected")
        paths.setdefault(os.path.normcase(path), path)
    return list(paths.values())


def _protected_notes(paths: list) -> list:
    """Entries that are accepted but will not do what somebody expects."""
    notes = []
    for path in paths:
        if monitored_path(path) is None:
            notes.append(f"Outside the monitored folder, so changes are not seen: {path}")
        elif not os.path.lexists(path):
            notes.append(f"Does not exist yet: {path}")
    return notes


@api_bp.route("/settings", methods=["POST"])
def update_settings():
    data = request.get_json(silent=True) or {}
    # Check everything before changing anything
    if "repeated_access_threshold" in data:
        _int(data["repeated_access_threshold"], "repeated_access_threshold", 10, 1, 100_000)
    for name in ("protected_extensions", "approved_processes", "unauthorized_users"):
        if name in data:
            data[name] = _text_list(data[name], name)
    if "protected_files" in data:
        data["protected_files"] = _protected_paths(data["protected_files"])
    if scan_schedule.SETTING in data:
        data[scan_schedule.SETTING] = _int(data[scan_schedule.SETTING], scan_schedule.SETTING, 0, 0, scan_schedule.MAX_MINUTES)
    if notify.SETTING in data and data[notify.SETTING] not in notify.LEVELS:
        raise BadRequest(f"'{notify.SETTING}' must be one of {list(notify.LEVELS)}")
    for name in (scan_schedule.SETTING, notify.SETTING):
        if name in data:
            db.set_policy_config(name, data[name], user=auth.actor())
    if "repeated_access_threshold" in data:
        t = _int(data["repeated_access_threshold"], "repeated_access_threshold", 10, 1, 100_000)
        config.REPEATED_ACCESS_THRESHOLD = t
        db.set_policy_config("repeated_access_threshold", t, user=auth.actor())
    if "protected_files" in data:
        config.PROTECTED_FILES = data["protected_files"]
        db.set_policy_config("protected_files", data["protected_files"], user=auth.actor())
    if "protected_extensions" in data:
        config.PROTECTED_EXTENSIONS = data["protected_extensions"]
        db.set_policy_config("protected_extensions", data["protected_extensions"], user=auth.actor())
    if "approved_processes" in data:
        config.APPROVED_PROCESSES = data["approved_processes"]
        db.set_policy_config("approved_processes", data["approved_processes"], user=auth.actor())
    if "unauthorized_users" in data:
        config.UNAUTHORIZED_USERS = data["unauthorized_users"]
        db.set_policy_config("unauthorized_users", data["unauthorized_users"], user=auth.actor())
    if "watch_dir" in data:
        monitor.stop_monitoring()
        monitor.start_monitoring(data["watch_dir"])
    refresh_rules_from_db()
    result = {"ok": True}
    if "protected_files" in data:
        result.update(protected_files=data["protected_files"], notes=_protected_notes(data["protected_files"]))
    return jsonify(result)


# ─── Alert emails ─────────────────────────────────────────────────────────────

EMAIL_TESTS = SlidingWindowLimiter(limit=3, window_secs=300)


@api_bp.route("/notifications")
def notifications():
    return jsonify({"configured": notify.configured(), "to": config.ALERT_EMAIL_TO, "server": config.SMTP_HOST,
                    "min_severity": notify.min_severity(), "last_sent": notify.last_sent, "last_error": notify.last_error,
                    "scan_every_minutes": scan_schedule.every_minutes(), "next_scan": scan_schedule.next_run()})


@api_bp.route("/notifications/test", methods=["POST"])
def test_notification():
    if not notify.configured():
        raise BadRequest("Emails are not set up: set FILEGUARDIAN_SMTP_HOST and FILEGUARDIAN_ALERT_EMAIL_TO")
    allowed, retry = EMAIL_TESTS.hit("all")
    if not allowed:
        return jsonify({"error": f"Too many test emails. Try again in {retry:.0f} s."}), 429
    try:
        notify.send_test()
    except Exception:
        return jsonify({"error": f"Not sent: {notify.last_error}."}), 502
    return jsonify({"ok": True})


# ─── Monitored Files / Info ───────────────────────────────────────────────────

@api_bp.route("/files")
def monitored_files():
    files = db.get_unique_files()
    return jsonify(files)


@api_bp.route("/file/info")
def file_info():
    path = _require_monitored_path(request.args.get("path", ""))
    meta = permission_analyzer.analyze_file(path)
    if meta is None:
        return jsonify({"error": "file not accessible"}), 404
    return jsonify(meta)


@api_bp.route("/directory/scan")
def directory_scan():
    path = _require_monitored_path(request.args.get("path") or monitor.get_watch_dir())
    results = permission_analyzer.directory_permissions_summary(path)
    return jsonify(results)


@api_bp.route("/monitor/start", methods=["POST"])
def start_monitor():
    data = request.get_json(silent=True) or {}
    watch_dir = data.get("path", config.DEFAULT_WATCH_DIR)
    try:
        monitor.start_monitoring(watch_dir)
        return jsonify({"ok": True, "watching": watch_dir})
    except Exception as exc:
        logger.error("monitor start failed: %s", exc)
        return jsonify({"ok": False, "error": "could not start monitoring (see server log)"}), 500


@api_bp.route("/monitor/stop", methods=["POST"])
def stop_monitor():
    monitor.stop_monitoring()
    return jsonify({"ok": True})


@api_bp.route("/monitor/status")
def monitor_status():
    obs = monitor._observer
    return jsonify({
        "running":   bool(obs and obs.is_alive()),
        "watch_dir": monitor.get_watch_dir(),
    })


@api_bp.route("/env")
def env_check():
    import sys
    scripts_dir = os.path.join(config.BASE_DIR, "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    try:
        from check_environment import run_all_checks
        checks = run_all_checks()
        return jsonify(checks)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@api_bp.route("/process/<int:pid>")
def process_info(pid: int):
    info = process_attribution.get_process_info(pid)
    return jsonify(info)


# ─── Demo: visitor-triggered attacks ──────────────────────────────────────────
# The one write action the public demo allows. Visitors choose from a fixed
# catalogue by id; there are no paths or parameters to abuse, and both
# per-visitor and global rate limits apply.

ATTACKS_PER_CLIENT = SlidingWindowLimiter(limit=6, window_secs=60)
ATTACKS_GLOBAL = SlidingWindowLimiter(limit=40, window_secs=60)


@api_bp.route("/demo/attacks")
def demo_attacks():
    if not config.DEMO_MODE:
        return jsonify({"enabled": False, "attacks": []})
    return jsonify({"enabled": True, "attacks": demo_scenario.available_attacks(),
                    "limit_per_minute": ATTACKS_PER_CLIENT.limit})


@api_bp.route("/demo/simulate/<attack_id>", methods=["POST"])
def demo_simulate(attack_id: str):
    if not config.DEMO_MODE:
        return jsonify({"error": "Attack simulation is only available in demo mode."}), 404
    if attack_id not in demo_scenario.ATTACKS:
        return jsonify({"error": "Unknown attack."}), 404

    allowed, retry = ATTACKS_PER_CLIENT.hit(client_id())
    if allowed:
        allowed, retry = ATTACKS_GLOBAL.hit("global")
    if not allowed:
        resp = jsonify({"error": f"Too many attacks, try again in {retry:.0f}s.", "retry_after": retry})
        resp.headers["Retry-After"] = str(max(1, int(retry + 0.5)))
        return resp, 429

    try:
        result = demo_scenario.simulate(attack_id)
    except demo_scenario.AttackUnavailable as exc:
        return jsonify({"error": str(exc)}), 409
    return jsonify({"ok": True, **result})
