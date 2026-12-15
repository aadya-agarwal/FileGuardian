"""
FileGuardian – authentication and role-based access control.

Roles (each includes the permissions of the ones before it):
  viewer  – read every page, alert, incident and export
  analyst – also triage: acknowledge alerts, change incident status, run FIM scans
  admin   – also configure: rules, settings, monitoring, FIM baselines, user accounts

Design notes
  * Passwords are stored only as salted scrypt hashes (werkzeug).
  * Unknown usernames are checked against a dummy hash, so a failed login takes
    the same time whether or not the account exists (no username enumeration).
  * Sessions are signed cookies holding only the user id and a session version.
    Changing a user's password or role bumps the version, ending their old sessions.
  * Access is decided centrally by required_role(method, path), default-deny:
    any state-changing endpoint not explicitly listed needs admin.
  * The first admin is created through a one-time setup link printed to the
    server console, so there is never a default password.
"""
import hmac
import re
import secrets
import logging
from typing import Optional

from flask import g, session
from werkzeug.security import check_password_hash, generate_password_hash

import config
from database import db

logger = logging.getLogger(__name__)

ROLES = ("viewer", "analyst", "admin")
_RANK = {role: i for i, role in enumerate(ROLES, start=1)}

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MIN_PASSWORD_LEN = 10
MAX_PASSWORD_LEN = 256
_COMMON_PASSWORDS = {
    "password123", "1234567890", "qwertyuiop", "password1234", "administrator",
    "iloveyou123", "letmein1234", "fileguardian", "changeme123", "welcome1234",
}

# Hash of a random value: verified against when the username does not exist,
# so both branches cost one scrypt computation.
_DUMMY_HASH = generate_password_hash(secrets.token_hex(16))
_setup_token: Optional[str] = None


# ─── Passwords ────────────────────────────────────────────────────────────────

def hash_password(password: str) -> str:
    return generate_password_hash(password)          # scrypt, random salt


def password_problem(password: str, username: str = "") -> Optional[str]:
    """Return a human-readable reason the password is unacceptable, or None."""
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LEN:
        return f"Password must be at least {MIN_PASSWORD_LEN} characters."
    if len(password) > MAX_PASSWORD_LEN:
        return f"Password must be at most {MAX_PASSWORD_LEN} characters."
    if username and password.lower() == username.lower():
        return "Password must not be the same as the username."
    if password.lower() in _COMMON_PASSWORDS:
        return "That password is too common."
    return None


def username_problem(username: str) -> Optional[str]:
    if not isinstance(username, str) or not USERNAME_RE.match(username):
        return "Username must be 3–32 characters: letters, digits, '.', '_' or '-'."
    return None


def role_problem(role: str) -> Optional[str]:
    return None if role in ROLES else f"Role must be one of: {', '.join(ROLES)}."


def authenticate(username: str, password: str) -> Optional[dict]:
    """Return the user row if the credentials are valid, else None (constant-work)."""
    user = db.get_user(username) if isinstance(username, str) and username else None
    if user is None:
        check_password_hash(_DUMMY_HASH, password or "")
        return None
    return user if check_password_hash(user["password_hash"], password or "") else None


# ─── Sessions ─────────────────────────────────────────────────────────────────

def login(user: dict) -> None:
    session.clear()                                   # fresh session: prevents session fixation
    session.permanent = True                          # lifetime = SESSION_HOURS
    session["uid"] = user["id"]
    session["sv"] = user["session_version"]
    db.record_login(user["id"])
    g.pop("fg_user", None)


def logout() -> None:
    session.clear()
    g.pop("fg_user", None)


def current_user() -> Optional[dict]:
    """
    The signed-in user (public fields only), or a synthetic identity when
    authentication is off: 'local' admin for a private install, 'demo-visitor'
    viewer for the public demo. Cached per request.
    """
    if "fg_user" in g:
        return g.fg_user
    user = None
    if config.DEMO_MODE:
        user = {"username": "demo-visitor", "role": "viewer", "id": None}
    elif not config.AUTH_ENABLED:
        user = {"username": "local", "role": "admin", "id": None}
    else:
        uid = session.get("uid")
        row = db.get_user_by_id(uid) if uid else None
        if row and row["session_version"] == session.get("sv"):
            user = {"username": row["username"], "role": row["role"], "id": row["id"]}
        elif uid:
            session.clear()                           # account deleted or password/role changed
    g.fg_user = user
    return user


def has_role(user: Optional[dict], role: str) -> bool:
    return bool(user) and _RANK.get(user["role"], 0) >= _RANK[role]


def actor() -> str:
    """Name recorded in audit trails: always the authenticated account, never request input."""
    user = current_user()
    return user["username"] if user else "anonymous"


# ─── First-run setup ──────────────────────────────────────────────────────────

def setup_needed() -> bool:
    return config.AUTH_ENABLED and not config.DEMO_MODE and db.count_users() == 0


def setup_token() -> str:
    """One-time token for creating the first admin; printed to the server console."""
    global _setup_token
    if _setup_token is None:
        _setup_token = secrets.token_urlsafe(24)
    return _setup_token


def check_setup_token(token: str) -> bool:
    return bool(token) and _setup_token is not None and hmac.compare_digest(token, _setup_token)


def consume_setup_token() -> None:
    global _setup_token
    _setup_token = None


# ─── Access policy ────────────────────────────────────────────────────────────

PUBLIC_PATHS = ("/login", "/setup", "/api/auth/login", "/api/auth/setup", "/healthz")
PUBLIC_PREFIXES = ("/static/",)

# State-changing endpoints analysts may use (triage). Everything else that changes
# state is admin-only by default.
_ANALYST_WRITES = [
    ("POST", re.compile(r"^/api/alerts/\d+/ack$")),
    ("PUT",  re.compile(r"^/api/incidents/[^/]+/status$")),
    ("POST", re.compile(r"^/api/fim/scan$")),
    ("POST", re.compile(r"^/api/log-integrity/verify$")),
]
# Any signed-in user may log out or change their own password.
_SELF_SERVICE = [
    ("POST", re.compile(r"^/api/auth/logout$")),
    ("PUT",  re.compile(r"^/api/auth/password$")),
]
# Reads that expose accounts or host internals
_ADMIN_READS = re.compile(r"^/api/(users(/|$)|process/|env$|notifications$)")

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def required_role(method: str, path: str) -> Optional[str]:
    """Minimum role for a request, or None if it is public. Default-deny for writes."""
    if path in PUBLIC_PATHS or path.startswith(PUBLIC_PREFIXES):
        return None
    if method in SAFE_METHODS:
        return "admin" if _ADMIN_READS.match(path) else "viewer"
    if any(m == method and rx.match(path) for m, rx in _SELF_SERVICE):
        return "viewer"
    if any(m == method and rx.match(path) for m, rx in _ANALYST_WRITES):
        return "analyst"
    return "admin"
