"""
FileGuardian – login, first-run setup and user management routes.
Access control itself is enforced centrally in core/security.py + core/auth.py.
"""
import logging
import sqlite3

from flask import Blueprint, jsonify, redirect, render_template, request

import config
from core import auth
from core.ratelimit import SlidingWindowLimiter, client_id
from core.security import safe_next
from database import db

logger = logging.getLogger(__name__)
auth_bp = Blueprint("auth", __name__)

# Brute-force protection: per client address and per targeted account.
LOGIN_PER_CLIENT = SlidingWindowLimiter(limit=10, window_secs=300)
LOGIN_PER_ACCOUNT = SlidingWindowLimiter(limit=5, window_secs=300)


def _json() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _too_many(retry: float):
    resp = jsonify({"error": f"Too many sign-in attempts. Try again in {retry:.0f} s."})
    resp.headers["Retry-After"] = str(max(1, int(retry + 0.5)))
    return resp, 429


def _public_user(user: dict) -> dict:
    return {"username": user["username"], "role": user["role"]}


# ─── Pages ────────────────────────────────────────────────────────────────────

@auth_bp.route("/login")
def login_page():
    if not config.AUTH_ENABLED or config.DEMO_MODE:
        return redirect("/")
    if auth.setup_needed():
        return redirect("/setup")
    if auth.current_user():
        return redirect(safe_next(request.args.get("next", "/")))
    return render_template("login.html", next=safe_next(request.args.get("next", "/")))


@auth_bp.route("/setup")
def setup_page():
    if not auth.setup_needed():
        return redirect("/login" if config.AUTH_ENABLED and not config.DEMO_MODE else "/")
    return render_template("setup.html", token=request.args.get("token", ""))


# ─── Session API ──────────────────────────────────────────────────────────────

@auth_bp.route("/api/auth/setup", methods=["POST"])
def api_setup():
    if not auth.setup_needed():
        return jsonify({"error": "Setup has already been completed."}), 409
    data = _json()
    if not auth.check_setup_token(str(data.get("token", ""))):
        logger.warning("First-run setup attempted with an invalid token from %s", client_id())
        return jsonify({"error": "Invalid or expired setup link. Use the link printed in the server console."}), 403
    username, password = str(data.get("username", "")).strip(), data.get("password", "")
    problem = auth.username_problem(username) or auth.password_problem(password, username)
    if problem:
        return jsonify({"error": problem}), 400
    uid = db.create_user(username, auth.hash_password(password), "admin")
    auth.consume_setup_token()
    db.add_policy_audit_log("USER_CREATE", username, "", "admin", user=username,
                            reason="First administrator created through the one-time setup link")
    auth.login(db.get_user_by_id(uid))
    logger.info("First administrator account %r created", username)
    return jsonify({"ok": True, "user": {"username": username, "role": "admin"}})


@auth_bp.route("/api/auth/login", methods=["POST"])
def api_login():
    if not config.AUTH_ENABLED or config.DEMO_MODE:
        return jsonify({"error": "Sign-in is not enabled on this server."}), 404
    data = _json()
    username, password = str(data.get("username", "")).strip(), data.get("password", "")

    allowed, retry = LOGIN_PER_CLIENT.hit(client_id())
    if allowed:
        allowed, retry = LOGIN_PER_ACCOUNT.hit(username.lower())
    if not allowed:
        logger.warning("Sign-in rate limit hit for account %r from %s", username, client_id())
        return _too_many(retry)

    user = auth.authenticate(username, password)
    if user is None:
        logger.warning("Failed sign-in for account %r from %s", username, client_id())
        # Same message whether the account exists or not
        return jsonify({"error": "Invalid username or password."}), 401
    auth.login(user)
    logger.info("User %r signed in from %s", user["username"], client_id())
    return jsonify({"ok": True, "user": _public_user(user), "next": safe_next(str(data.get("next", "/")))})


@auth_bp.route("/api/auth/logout", methods=["POST"])
def api_logout():
    auth.logout()
    return jsonify({"ok": True})


@auth_bp.route("/api/auth/me")
def api_me():
    user = auth.current_user()
    return jsonify({"authenticated": user is not None, "user": _public_user(user) if user else None})


@auth_bp.route("/api/auth/password", methods=["PUT"])
def api_change_own_password():
    me = auth.current_user()
    if not me or me.get("id") is None:
        return jsonify({"error": "Only signed-in accounts can change a password."}), 400
    data = _json()
    row = db.get_user_by_id(me["id"])
    if not auth.authenticate(row["username"], data.get("current_password", "")):
        return jsonify({"error": "Current password is incorrect."}), 403
    problem = auth.password_problem(data.get("new_password", ""), row["username"])
    if problem:
        return jsonify({"error": problem}), 400
    db.update_user(row["username"], password_hash=auth.hash_password(data["new_password"]))
    auth.login(db.get_user_by_id(me["id"]))          # keep this session, end all others
    db.add_policy_audit_log("USER_PASSWORD", row["username"], "", "changed", user=row["username"],
                            reason="User changed their own password")
    return jsonify({"ok": True})


# ─── User management (admin) ──────────────────────────────────────────────────

@auth_bp.route("/api/users")
def api_list_users():
    return jsonify(db.list_users())


@auth_bp.route("/api/users", methods=["POST"])
def api_create_user():
    data = _json()
    username = str(data.get("username", "")).strip()
    role = str(data.get("role", "viewer"))
    password = data.get("password", "")
    problem = auth.username_problem(username) or auth.role_problem(role) or auth.password_problem(password, username)
    if problem:
        return jsonify({"error": problem}), 400
    try:
        db.create_user(username, auth.hash_password(password), role)
    except sqlite3.IntegrityError:
        return jsonify({"error": f"An account named '{username}' already exists."}), 409
    db.add_policy_audit_log("USER_CREATE", username, "", role, user=auth.actor(), reason="Account created")
    return jsonify({"ok": True, "user": {"username": username, "role": role}}), 201


@auth_bp.route("/api/users/<username>", methods=["PUT"])
def api_update_user(username: str):
    target = db.get_user(username)
    if not target:
        return jsonify({"error": "No such account."}), 404
    data = _json()
    role, password = data.get("role"), data.get("password")
    if role is not None:
        problem = auth.role_problem(role)
        if problem:
            return jsonify({"error": problem}), 400
        if target["role"] == "admin" and role != "admin" and db.count_admins() <= 1:
            return jsonify({"error": "This is the last admin account; promote someone else first."}), 409
    if password is not None:
        problem = auth.password_problem(password, target["username"])
        if problem:
            return jsonify({"error": problem}), 400
    if role is None and password is None:
        return jsonify({"error": "Nothing to change."}), 400
    db.update_user(target["username"], role=role,
                   password_hash=auth.hash_password(password) if password is not None else None)
    changes = ", ".join(x for x in (f"role={role}" if role else "", "password reset" if password else "") if x)
    db.add_policy_audit_log("USER_UPDATE", target["username"], target["role"], changes, user=auth.actor(),
                            reason="Account changed by an administrator; existing sessions ended")
    return jsonify({"ok": True})


@auth_bp.route("/api/users/<username>", methods=["DELETE"])
def api_delete_user(username: str):
    target = db.get_user(username)
    if not target:
        return jsonify({"error": "No such account."}), 404
    me = auth.current_user()
    if me and me.get("id") == target["id"]:
        return jsonify({"error": "You cannot delete your own account."}), 409
    if target["role"] == "admin" and db.count_admins() <= 1:
        return jsonify({"error": "This is the last admin account."}), 409
    db.delete_user(target["username"])
    db.add_policy_audit_log("USER_DELETE", target["username"], target["role"], "deleted", user=auth.actor(),
                            reason="Account deleted")
    return jsonify({"ok": True})
