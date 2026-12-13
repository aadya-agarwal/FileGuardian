"""
FileGuardian – API for checking that the recorded history was not tampered with.
"""
import logging

from flask import Blueprint, jsonify, request

from core import auth, log_integrity
from database import db, seal

logger = logging.getLogger(__name__)
log_integrity_bp = Blueprint("log_integrity", __name__, url_prefix="/api/log-integrity")

MAX_SHOWN = 100


def _body() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _shown(result: dict) -> dict:
    """The newest result, with a bounded list of problems: the unreviewed ones first."""
    if result is None:
        return {"checked_at": None}
    problems = sorted(result["problems"], key=lambda p: p["reviewed"])
    return {**result, "problems": [{"text": p["text"], "reviewed": p["reviewed"]} for p in problems[:MAX_SHOWN]],
            "problem_count": len(problems), "unreviewed": sum(not p["reviewed"] for p in problems)}


@log_integrity_bp.route("", methods=["GET"])
def latest():
    return jsonify(_shown(log_integrity.last_result()))


@log_integrity_bp.route("/verify", methods=["POST"])
def verify():
    text = str(_body().get("key") or "").strip()
    try:
        key = seal.parse_key(text) if text else None
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(_shown(log_integrity.check(key)))


@log_integrity_bp.route("/key", methods=["POST"])
def new_key():
    key = db.create_verification_key()
    db.add_policy_audit_log("LOG_KEY_CREATE", "history", "", "new verification key", user=auth.actor())
    logger.info("New verification key created by %s", auth.actor())          # never log the key itself
    return jsonify({"ok": True, "key": key}), 201


@log_integrity_bp.route("/review", methods=["POST"])
def review():
    data = _body()
    note = str(data.get("note") or "").strip()[:500]
    if not note:
        return jsonify({"error": "Write down what you found out. It becomes part of the history."}), 400
    try:
        count = log_integrity.review(data.get("checked_at"), auth.actor(), note)
    except log_integrity.OutdatedCheck:
        return jsonify({"error": "The history was checked again in the meantime. Look at the new result first."}), 409
    return jsonify({"ok": True, "reviewed": count})
