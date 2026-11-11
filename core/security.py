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
"""
import hmac
import hashlib
import logging
from urllib.parse import urlsplit

from flask import Flask, request, jsonify, abort

import config

logger = logging.getLogger(__name__)

CSRF_HEADER   = "X-CSRF-Token"
SAFE_METHODS  = {"GET", "HEAD", "OPTIONS"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}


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


def init_security(app: Flask) -> None:
    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def _guard():
        if not host_allowed(request.host):
            logger.warning("Rejected request with untrusted Host header: %r", request.host)
            abort(403)

        if request.method in SAFE_METHODS:
            return None

        if not origin_allowed(request.headers.get("Origin", ""), request.host):
            logger.warning("Rejected cross-origin %s %s from %r",
                           request.method, request.path, request.headers.get("Origin"))
            return jsonify({"error": "cross-origin request rejected"}), 403

        token = request.headers.get(CSRF_HEADER, "")
        if not hmac.compare_digest(token, csrf_token()):
            return jsonify({"error": f"missing or invalid {CSRF_HEADER} header"}), 403
        return None

    @app.after_request
    def _headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        return resp
