"""
FileGuardian – Main Flask Application Entry Point
"""
import os
import sys
import logging
import threading
import time
import signal

# ─── Ensure project root is on path ──────────────────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import config
from database import db
from core import folder_lock, log_integrity, monitor, notify, scan_schedule
from core.policy_engine import refresh_rules_from_db
from core.timefmt import iso_utc

# ─── Logging setup ────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(config.LOG_FILE, encoding="utf-8"),
    ],
)
logger = logging.getLogger("fileguardian")

# ─── Flask app ────────────────────────────────────────────────────────────────
from flask import Flask
from markupsafe import Markup
from routes.api   import api_bp
from routes.pages import pages_bp
from routes.auth  import auth_bp
from routes.locks import locks_bp
from routes.log_integrity import log_integrity_bp

app = Flask(__name__,
            template_folder="templates",
            static_folder="static")
app.secret_key = config.SECRET_KEY
app.config["TEMPLATES_AUTO_RELOAD"] = True

@app.template_filter('datetimeformat')
def datetimeformat(value):
    """UTC, for main.js to show in the visitor's timezone. Readable as it is without JavaScript."""
    iso = iso_utc(value)
    if iso is None:
        return "—" if value is None else str(value)
    return Markup('<time datetime="{}">{} UTC</time>').format(iso, iso[:-1].replace("T", " "))

from core.security import init_security
init_security(app)

app.register_blueprint(api_bp)
app.register_blueprint(pages_bp)
app.register_blueprint(auth_bp)
app.register_blueprint(locks_bp)
app.register_blueprint(log_integrity_bp)


# ─── Performance sampler ──────────────────────────────────────────────────────
_perf_stop = threading.Event()

def _perf_sampler():
    import psutil
    proc = psutil.Process(os.getpid())
    while not _perf_stop.is_set():
        try:
            cpu  = psutil.cpu_percent(interval=None)
            mem  = round(proc.memory_info().rss / 1_048_576, 2)
            eps  = monitor.events_per_second()

            t0   = time.time()
            db.insert_perf_sample(cpu, mem, eps, round((time.time()-t0)*1000, 2))
        except Exception as exc:
            logger.debug("Perf sampler error: %s", exc)
        _perf_stop.wait(config.PERF_SAMPLE_INTERVAL)

_perf_thread = threading.Thread(target=_perf_sampler, daemon=True, name="perf-sampler")


# ─── Startup ──────────────────────────────────────────────────────────────────
def startup():
    logger.info("=" * 60)
    logger.info("  FileGuardian - File Change Monitoring and Integrity Checking")
    logger.info("=" * 60)

    # Init DB
    db.init_db()
    refresh_rules_from_db()

    # Was the history changed while FileGuardian was not running?
    log_integrity.start()

    # Create demo dir
    os.makedirs(config.DEMO_DIR, exist_ok=True)

    # Before monitoring starts, so that the first change already counts
    folder_lock.start()

    # Start file monitoring
    monitor.start_monitoring(config.DEFAULT_WATCH_DIR)

    scan_schedule.start()
    notify.start()

    # Start perf sampler
    _perf_thread.start()

    if config.DEMO_MODE:
        from core import demo
        demo.start(monitor.get_watch_dir())
        logger.info("PUBLIC DEMO MODE: dashboard is read-only")

    logger.info("Dashboard -> http://%s:%d", config.FLASK_HOST, config.FLASK_PORT)
    _announce_setup()


def _announce_setup():
    """First run: print a one-time link for creating the admin account (no default password)."""
    from core import auth
    if not auth.setup_needed():
        return
    host = "127.0.0.1" if config.FLASK_HOST in ("0.0.0.0", "::") else config.FLASK_HOST
    url = f"http://{host}:{config.FLASK_PORT}/setup?token={auth.setup_token()}"
    banner = "=" * 72
    # Printed (not only logged) so it is visible however logging is configured
    print("\n".join([
        "", banner,
        "  No accounts yet. Create the administrator account here (one-time link):",
        f"    {url}",
        "  Or from a terminal:  python scripts/manage_users.py add <name> --role admin",
        banner, "",
    ]), flush=True)


def shutdown():
    _perf_stop.set()
    folder_lock.stop()
    log_integrity.stop()
    scan_schedule.stop()
    notify.stop()
    if config.DEMO_MODE:
        from core import demo
        demo.stop()
    monitor.stop_monitoring()


# ─── Signal handling ──────────────────────────────────────────────────────────
def _handle_signal(sig, frame):
    logger.info("Received signal %s – shutting down …", sig)
    shutdown()
    sys.exit(0)

try:
    signal.signal(signal.SIGINT,  _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)
except (ValueError, AttributeError):
    pass


# ─── Main ─────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    startup()
    try:
        # Production WSGI server when available (pip install ".[prod]")
        from waitress import serve
        logger.info("Serving with waitress")
        serve(app, host=config.FLASK_HOST, port=config.FLASK_PORT,
              threads=max(16, config.DEMO_MAX_STREAMS + 8),  # SSE streams each hold a thread
              channel_timeout=3600)  # long timeout: SSE streams stay open
        sys.exit(0)
    except ImportError:
        logger.info("waitress not installed; using Flask development server")
    app.run(
        host=config.FLASK_HOST,
        port=config.FLASK_PORT,
        debug=config.FLASK_DEBUG,
        threaded=True,
        use_reloader=False,  # Prevent double startup
    )
