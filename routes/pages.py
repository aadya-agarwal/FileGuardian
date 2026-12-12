"""
FileGuardian 2.0 – Page Routes (HTML Views)
"""
from flask import Blueprint, render_template, request, redirect, url_for
from database import db
from core import monitor, incident_manager
from core.paths import monitored_path
import config

pages_bp = Blueprint("pages", __name__)


@pages_bp.route("/")
def dashboard():
    stats = db.get_event_stats()
    recent = db.get_events(limit=15)
    alerts = db.get_events(limit=10, status="SUSPICIOUS")
    perf   = monitor.get_perf_stats()
    open_incidents = db.get_incidents(status="OPEN", limit=5)
    fim_entries = db.get_fim_baseline()
    return render_template("dashboard.html",
                           stats=stats, recent=recent,
                           alerts=alerts, perf=perf,
                           incidents=open_incidents,
                           fim_count=len(fim_entries),
                           watch_dir=monitor.get_watch_dir() or config.DEFAULT_WATCH_DIR)


@pages_bp.route("/live")
def live():
    return render_template("live.html",
                           watch_dir=monitor.get_watch_dir() or config.DEFAULT_WATCH_DIR)


@pages_bp.route("/files")
def files():
    files_list = db.get_unique_files()
    return render_template("files.html", files=files_list)


@pages_bp.route("/file-detail")
def file_detail():
    from core.permission_analyzer import analyze_file
    path = request.args.get("path", "")
    if path:
        allowed = monitored_path(path)
        if allowed is None:
            # Same answer whether or not the file exists, so nothing is revealed
            return render_template("file_detail.html", path=path, denied=True, meta=None, events=[]), 403
        path = allowed
    meta = analyze_file(path) if path else None
    events_list = []
    if path:
        with db.get_read_db() as conn:
            rows = conn.execute(
                "SELECT * FROM events WHERE file_path=? ORDER BY timestamp DESC LIMIT 50",
                (path,)
            ).fetchall()
            events_list = [dict(r) for r in rows]
    else:
        events_list = db.get_events(limit=50)

    return render_template("file_detail.html", path=path, meta=meta, events=events_list)


@pages_bp.route("/alerts")
def alerts():
    rule = request.args.get("rule_id")
    sev = request.args.get("severity")
    ack = request.args.get("ack_status")
    alerts_list = db.get_events(limit=100, status="SUSPICIOUS", rule_id=rule, severity=sev, ack_status=ack)
    return render_template("alerts.html", alerts=alerts_list, current_rule=rule, current_sev=sev, current_ack=ack)


@pages_bp.route("/incidents")
def incidents():
    status = request.args.get("status")
    severity = request.args.get("severity")
    inc_list = db.get_incidents(status=status, severity=severity, limit=100)
    return render_template("incidents.html", incidents=inc_list, current_status=status, current_sev=severity)


@pages_bp.route("/incident/<incident_id>")
def incident_detail(incident_id: str):
    inc = incident_manager.get_incident_timeline(incident_id)
    if not inc:
        return redirect(url_for("pages.incidents"))
    return render_template("incident_detail.html", incident=inc)


@pages_bp.route("/fim")
def fim_dashboard():
    baseline = db.get_fim_baseline()
    scans = db.get_fim_scans(limit=10)
    return render_template("fim.html", baseline=baseline, scans=scans, watch_dir=monitor.get_watch_dir() or config.DEFAULT_WATCH_DIR)


@pages_bp.route("/analytics")
def analytics():
    perf_hist = db.get_recent_perf(30)
    return render_template("analytics.html", perf_hist=perf_hist)


@pages_bp.route("/settings")
def settings():
    rules = db.get_policy_rules()
    audit_logs = db.get_policy_audit_logs(limit=25)
    p_config = db.get_policy_config()
    return render_template("settings.html", rules=rules, config=config, policy_config=p_config, audit_logs=audit_logs)
