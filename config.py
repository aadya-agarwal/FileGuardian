"""
FileGuardian Configuration
Central configuration for all modules.

Most values can be overridden with environment variables (prefix FILEGUARDIAN_),
which is how tests and the Docker image redirect data away from the project folder.
"""
import os
import secrets
import platform

# ─── Platform Detection ───────────────────────────────────────────────────────
IS_LINUX   = platform.system() == "Linux"
IS_WINDOWS = platform.system() == "Windows"
IS_MAC     = platform.system() == "Darwin"
# POSIX permission bits are only meaningful on Linux/macOS. On Windows, os.stat()
# synthesises 0o666 / 0o444 from the read-only flag, so permission rules must not run.
POSIX_PERMISSIONS = not IS_WINDOWS


def _env(name: str, default):
    return os.environ.get(f"FILEGUARDIAN_{name}", default)


# The only place the version is written: pyproject.toml and the dashboard read it from here.
VERSION = "2.1.0"

# ─── Paths ────────────────────────────────────────────────────────────────────
BASE_DIR   = os.path.dirname(os.path.abspath(__file__))
DATA_DIR   = os.path.abspath(_env("DATA_DIR", os.path.join(BASE_DIR, "data")))
LOG_DIR    = os.path.abspath(_env("LOG_DIR",  os.path.join(BASE_DIR, "logs")))
STATIC_DIR = os.path.join(BASE_DIR, "static")

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(LOG_DIR,  exist_ok=True)

# ─── Database ─────────────────────────────────────────────────────────────────
DB_PATH = os.path.join(DATA_DIR, "fileguardian.db")

# ─── Demo Directory ───────────────────────────────────────────────────────────
HOME_DIR  = os.path.expanduser("~")
DEMO_DIR  = os.path.abspath(_env("WATCH_DIR", os.path.join(HOME_DIR, "FileGuardianDemo")))

# ─── Monitoring ───────────────────────────────────────────────────────────────
DEFAULT_WATCH_DIR   = DEMO_DIR
WATCH_RECURSIVE     = True
EVENT_BUFFER_SECS   = 0.5   # dedup window
EVENT_QUEUE_SIZE    = 10_000  # max raw events buffered before the pipeline drops (and counts) them
HASH_MAX_BYTES      = 256 * 1024 * 1024  # files larger than this are not hashed on every event
# Logs and databases change all the time by design. They are watched like any other file, but
# they do not count towards the repeated-change rule and are only hashed if baselined.
BUSY_FILE_SUFFIXES  = (".log", ".db", ".db-wal", ".db-shm", ".db-journal")
WATCH_EVENT_LATENCY = 0.1     # seconds watchdog 7 may batch OS events on Windows (its default is 1 s)
ATTR_BASELINE_MAX   = 50_000  # files whose permissions are remembered at start, to tell chmod from touch

# ─── Policy / Suspicious detection ───────────────────────────────────────────
REPEATED_ACCESS_THRESHOLD = 10    # events per minute to flag
MASS_ENCRYPTION_THRESHOLD = 5     # files that look encrypted within a minute to call it ransomware
PROTECTED_FILES           = []    # list of absolute paths treated as protected
PROTECTED_EXTENSIONS      = [".shadow", ".passwd", ".key", ".pem"]
UNAUTHORIZED_USERS        = []    # users not allowed on protected paths
APPROVED_PROCESSES        = []    # processes that may change protected files; empty = flag every change

# ─── Incidents ────────────────────────────────────────────────────────────────
INCIDENT_CORRELATION_WINDOW = 300.0  # seconds: suspicious events this close together are grouped

# ─── Flask ────────────────────────────────────────────────────────────────────
FLASK_HOST  = _env("HOST", "127.0.0.1")
# Hosting platforms (Render, Railway, Heroku...) tell the app which port to use via $PORT
FLASK_PORT  = int(_env("PORT", os.environ.get("PORT", 5000)))
FLASK_DEBUG = False

# Extra Host header values accepted besides localhost (comma separated), e.g. for Docker.
ALLOWED_HOSTS = {h.strip().lower() for h in _env("ALLOWED_HOSTS", "").split(",") if h.strip()}
# Render publishes the service's public hostname in this variable
if os.environ.get("RENDER_EXTERNAL_HOSTNAME"):
    ALLOWED_HOSTS.add(os.environ["RENDER_EXTERNAL_HOSTNAME"].lower())

# ─── Authentication ───────────────────────────────────────────────────────────
# On by default: the dashboard can stop monitoring and change rules, so it must not
# be usable by whoever can reach the port. Tests and the read-only public demo
# turn it off (the demo serves anonymous visitors as viewers).
AUTH_ENABLED   = _env("AUTH", "on").strip().lower() not in ("off", "0", "false", "no")
SESSION_HOURS  = int(_env("SESSION_HOURS", 12))
# Set to 1 when served over HTTPS so the session cookie is never sent in clear text
SECURE_COOKIES = _env("SECURE_COOKIES", "0") == "1"

# ─── Alert emails ─────────────────────────────────────────────────────────────
# Off unless both a server and a recipient are set. Port 465 uses TLS from the start, any
# other port switches to TLS before signing in. Only these variables hold the password.
SMTP_HOST        = _env("SMTP_HOST", "").strip()
SMTP_PORT        = int(_env("SMTP_PORT", 587))
SMTP_USER        = _env("SMTP_USER", "")
SMTP_PASSWORD    = _env("SMTP_PASSWORD", "")
ALERT_EMAIL_FROM = _env("ALERT_EMAIL_FROM", "").strip()
ALERT_EMAIL_TO   = [a.strip() for a in _env("ALERT_EMAIL_TO", "").split(",") if a.strip()]

# ─── Public demo mode ─────────────────────────────────────────────────────────
# Read-only dashboard + scripted scenario of real file operations in the watch folder.
DEMO_MODE        = _env("DEMO_MODE", "0") == "1"
DEMO_MAX_STREAMS = int(_env("DEMO_MAX_STREAMS", 20))   # concurrent live-update connections
DEMO_STREAM_SECS = int(_env("DEMO_STREAM_SECS", 300))  # browsers reconnect automatically
REPO_URL         = _env("REPO_URL", "https://github.com/aadya-agarwal/FileGuardian")


def _load_or_create_secret(path: str) -> str:
    """Per-installation random secret, persisted so sessions/CSRF tokens survive restarts."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            value = fh.read().strip()
            if len(value) >= 32:
                return value
    except OSError:
        pass
    value = secrets.token_hex(32)
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(value)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except OSError:
        pass  # read-only data dir: fall back to an in-memory secret
    return value


SECRET_KEY = _env("SECRET_KEY", "") or _load_or_create_secret(os.path.join(DATA_DIR, ".secret_key"))

# ─── Audit / inotify ──────────────────────────────────────────────────────────
AUDITD_AVAILABLE  = False   # updated at runtime by env_check
INOTIFY_AVAILABLE = IS_LINUX

# ─── Logging ──────────────────────────────────────────────────────────────────
LOG_FILE   = os.path.join(LOG_DIR, "fileguardian.log")
LOG_LEVEL  = _env("LOG_LEVEL", "INFO")

# ─── Performance ──────────────────────────────────────────────────────────────
PERF_SAMPLE_INTERVAL = 5  # seconds between CPU/mem samples
