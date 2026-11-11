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
# psutil open_files() across every process takes tens of seconds on Windows (measured ~48 s),
# so per-event handle scanning is off by default there. Real Windows attribution needs ETW.
WINDOWS_HANDLE_SCAN = _env("WINDOWS_HANDLE_SCAN", "0") == "1"

# ─── Policy / Suspicious detection ───────────────────────────────────────────
REPEATED_ACCESS_THRESHOLD = 10    # events per minute to flag
PROTECTED_FILES           = []    # list of absolute paths treated as protected
PROTECTED_EXTENSIONS      = [".shadow", ".passwd", ".key", ".pem"]
UNAUTHORIZED_USERS        = []    # users not allowed on protected paths
APPROVED_PROCESSES        = []    # allowlist; empty = all allowed

# ─── Incidents ────────────────────────────────────────────────────────────────
INCIDENT_CORRELATION_WINDOW = 300.0  # seconds: suspicious events this close together are grouped

# ─── Flask ────────────────────────────────────────────────────────────────────
FLASK_HOST  = _env("HOST", "127.0.0.1")
FLASK_PORT  = int(_env("PORT", 5000))
FLASK_DEBUG = False

# Extra Host header values accepted besides localhost (comma separated), e.g. for Docker.
ALLOWED_HOSTS = {h.strip().lower() for h in _env("ALLOWED_HOSTS", "").split(",") if h.strip()}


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
