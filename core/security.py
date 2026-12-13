"""
FileGuardian – HTTP security layer for the local dashboard/API.

Threats addressed:
  * CSRF: any web page the user visits could previously send
    `POST http://127.0.0.1:5000/api/monitor/stop` (or disable rules) and the
    request would succeed. State-changing requests now require an
    `X-CSRF-Token` header. Browsers cannot attach custom headers to
    cross-origin requests without a CORS preflight, which this app never
    approves, and a foreign page cannot read the token.
  * DNS rebinding: a malicious domain that re-resolves to 127.0.0.1 could read
    API responses. Requests are rejected unless the Host header is a loopback
    name (or explicitly allowed via FILEGUARDIAN_ALLOWED_HOSTS).
  * Cross-origin form posts: a present-but-foreign Origin header is rejected.
  * Unauthorised use: every request is checked against the role it needs
    (core/auth.py, default-deny); signed-out API calls get 401, pages redirect
    to the login page.
"""
import platform
import hmac
import hashlib
import logging
from datetime import timedelta
from urllib.parse import urlsplit, quote

from flask import Flask, request, jsonify, abort, redirect

import config
from core import auth

logger = logging.getLogger(__name__)

CSRF_HEADER   = "X-CSRF-Token"
SAFE_METHODS  = {"GET", "HEAD", "OPTIONS"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}
# Read-only endpoints that expose host details (processes, environment), off in demo mode
DEMO_BLOCKED_PREFIXES = ("/api/process/", "/api/env")
# The only state-changing endpoint allowed in demo mode: catalogued, rate-limited attack
# simulation. It still goes through the Origin and CSRF checks below.
DEMO_ALLOWED_WRITES = ("/api/demo/simulate/",)


def csrf_token() -> str:
    """Per-installation token derived from the secret key (stable across restarts)."""
    return hmac.new(config.SECRET_KEY.encode(), b"fileguardian-csrf-v1", hashlib.sha256).hexdigest()


def _hostname(host_header: str) -> str:
    host = (host_header or "").strip().lower()
    if host.startswith("["):                      # [::1]:5000
        return host.split("]")[0] + "]"
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def host_allowed(host_header: str) -> bool:
    name = _hostname(host_header)
    return name in LOOPBACK_HOSTS or name in config.ALLOWED_HOSTS


def origin_allowed(origin: str, host_header: str) -> bool:
    if not origin:
        return True                                # same-origin fetches may omit it
    if origin == "null":
        return False
    return urlsplit(origin).netloc.lower() == (host_header or "").lower()


def safe_next(target: str) -> str:
    """Only allow redirects to a path on this site (no open redirects like //evil.com)."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return "/"
    return target


def _unauthenticated():
    if request.path.startswith("/api/"):
        return jsonify({"error": "Sign in required.", "login": "/login"}), 401
    if auth.setup_needed():
        return redirect("/setup")
    nxt = request.full_path.rstrip("?") if request.query_string else request.path
    return redirect("/login?next=" + quote(safe_next(nxt), safe="/"))


def _forbidden(user: dict, needed: str):
    logger.info("Denied %s %s for %s (role %s, needs %s)",
                request.method, request.path, user["username"], user["role"], needed)
    return jsonify({"error": f"Your role ({user['role']}) cannot do this; it needs {needed}."}), 403


def init_security(app: Flask) -> None:
    app.jinja_env.globals["csrf_token"] = csrf_token
    app.config.update(
        SESSION_COOKIE_NAME="fg_session",
        SESSION_COOKIE_HTTPONLY=True,            # not readable by page scripts
        SESSION_COOKIE_SAMESITE="Lax",           # not sent on cross-site POSTs
        SESSION_COOKIE_SECURE=config.SECURE_COOKIES,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=config.SESSION_HOURS),
    )

    @app.context_processor
    def _template_context():
        return {"version": config.VERSION, "platform_name": platform.system(),
                "demo_mode": config.DEMO_MODE, "repo_url": config.REPO_URL,
                "auth_enabled": config.AUTH_ENABLED and not config.DEMO_MODE,
                "current_user": auth.current_user()}

    @app.route("/healthz")
    def _healthz():
        # Liveness probe for Docker/hosting platforms. Exempt from the Host check
        # because probes often use an internal IP; it returns no data at all.
        return "ok", 200, {"Content-Type": "text/plain"}

    @app.before_request
    def _guard():
        if request.path == "/healthz":
            return None
        if not host_allowed(request.host):
            logger.warning("Rejected request with untrusted Host header: %r", request.host)
            abort(403)

        if config.DEMO_MODE:
            # Public demo: visitors can look at everything but change nothing,
            # and endpoints that reveal details about the host are switched off.
            if request.method not in SAFE_METHODS and not request.path.startswith(DEMO_ALLOWED_WRITES):
                return jsonify({"error": "This is a read-only live demo. "
                                         "Run FileGuardian locally to change settings."}), 403
            if request.path.startswith(DEMO_BLOCKED_PREFIXES):
                return jsonify({"error": "Disabled in the public demo."}), 403

        if request.method not in SAFE_METHODS:
            if not origin_allowed(request.headers.get("Origin", ""), request.host):
                logger.warning("Rejected cross-origin %s %s from %r",
                               request.method, request.path, request.headers.get("Origin"))
                return jsonify({"error": "cross-origin request rejected"}), 403

            token = request.headers.get(CSRF_HEADER, "")
            if not hmac.compare_digest(token, csrf_token()):
                return jsonify({"error": f"missing or invalid {CSRF_HEADER} header"}), 403

        # Authorisation (the public demo serves anonymous visitors as viewers instead)
        if config.AUTH_ENABLED and not config.DEMO_MODE:
            needed = auth.required_role(request.method, request.path)
            if needed:
                user = auth.current_user()
                if user is None:
                    return _unauthenticated()
                if not auth.has_role(user, needed):
                    return _forbidden(user, needed)
        return None

    @app.after_request
    def _headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        if request.path.startswith("/api/") and config.AUTH_ENABLED:
            resp.headers.setdefault("Cache-Control", "no-store")   # never cache account-scoped data
        return resp
