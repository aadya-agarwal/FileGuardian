"""
FileGuardian – folder lock API. Reading is open to every signed-in user; everything else
needs an administrator (core/auth.py denies by default), and unlocking also their password.
"""
import logging

from flask import Blueprint, jsonify, request

from core import auth, folder_lock
from core.ratelimit import SlidingWindowLimiter
from core.readonly import LockError

logger = logging.getLogger(__name__)
locks_bp = Blueprint("locks", __name__, url_prefix="/api/locks")

# The password is asked for again, so it must not be possible to guess it here either
UNLOCK_ATTEMPTS = SlidingWindowLimiter(limit=5, window_secs=300)


class BadValue(ValueError):
    pass


@locks_bp.errorhandler(LockError)
def _refused(exc):
    message = str(exc)
    return jsonify({"error": message[:1].upper() + message[1:] + "."}), 409


@locks_bp.errorhandler(folder_lock.UnknownFolder)
def _unknown(exc):
    return jsonify({"error": "That folder is not in the list."}), 404


@locks_bp.errorhandler(BadValue)
def _bad_value(exc):
    return jsonify({"error": str(exc)}), 400


def _body() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _whole_number(data: dict, name: str, label: str, default: int, lo: int, hi: int) -> int:
    value = data.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
        raise BadValue(f"{label} must be a whole number from {lo} to {hi}.")
    return value


def _settings() -> dict:
    data = _body()
    mode = data.get("mode", "dry_run")
    if mode not in folder_lock.MODES:
        raise BadValue(f"Mode must be one of: {', '.join(folder_lock.MODES)}.")
    return {
        "mode": mode,
        "threshold": _whole_number(data, "threshold", "The limit", folder_lock.DEFAULT_THRESHOLD,
                                   folder_lock.MIN_THRESHOLD, folder_lock.MAX_THRESHOLD),
        "auto_unlock_minutes": _whole_number(data, "auto_unlock_minutes", "Automatic unlock", 0,
                                             0, folder_lock.MAX_AUTO_UNLOCK),
        "user": auth.actor(),
    }


@locks_bp.route("", methods=["GET"])
def list_locks():
    return jsonify(folder_lock.list_rules())


@locks_bp.route("", methods=["POST"])
def add_lock():
    rule_id = folder_lock.add_rule(_body().get("folder"), **_settings())
    return jsonify({"ok": True, "id": rule_id}), 201


@locks_bp.route("/<int:rule_id>", methods=["PUT"])
def change_lock(rule_id: int):
    folder_lock.change_rule(rule_id, **_settings())
    return jsonify({"ok": True})


@locks_bp.route("/<int:rule_id>", methods=["DELETE"])
def remove_lock(rule_id: int):
    folder_lock.remove_rule(rule_id, user=auth.actor())
    return jsonify({"ok": True})


@locks_bp.route("/<int:rule_id>/lock", methods=["POST"])
def lock_folder(rule_id: int):
    failed = folder_lock.lock_now(rule_id, user=auth.actor())
    return jsonify({"ok": True, "not_locked": len(failed)})


@locks_bp.route("/<int:rule_id>/unlock", methods=["POST"])
def unlock_folder(rule_id: int):
    user = auth.current_user()
    if user["id"] is not None:        # None: sign-in is switched off, so there is no password
        allowed, retry = UNLOCK_ATTEMPTS.hit(str(user["id"]))
        if not allowed:
            resp = jsonify({"error": f"Too many attempts. Try again in {retry:.0f} s."})
            resp.headers["Retry-After"] = str(max(1, int(retry + 0.5)))
            return resp, 429
        if not auth.authenticate(user["username"], str(_body().get("password", ""))):
            logger.warning("Wrong password for unlocking a folder, account %r", user["username"])
            return jsonify({"error": "Wrong password. The folder is still locked."}), 403
    failed = folder_lock.unlock(rule_id, user=user["username"])
    return jsonify({"ok": True, "still_locked": len(failed)})
