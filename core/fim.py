"""
FileGuardian – File Integrity Monitoring (FIM) Engine
Calculates cryptographic SHA-256 baselines, detects unauthorized content alterations,
detects missing/deleted baseline files, inspects permission and ownership drift,
and securely handles large or inaccessible files.
"""
import os
import time
import hashlib
import logging
from typing import Optional, Dict, Any

from database import db
from core import permission_analyzer, readonly

logger = logging.getLogger(__name__)

# Chunk size for streaming hash calculation (prevents memory exhaustion on large files)
HASH_CHUNK_SIZE = 64 * 1024  # 64 KB


def calculate_sha256(path: str) -> Optional[str]:
    """
    Compute SHA-256 hash of a file safely using chunked streaming.
    Returns None if file does not exist, is inaccessible, or is a directory.
    """
    if not path or not os.path.exists(path) or os.path.isdir(path):
        return None
    try:
        hasher = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(HASH_CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)
        return hasher.hexdigest()
    except (FileNotFoundError, PermissionError, OSError) as exc:
        logger.warning("Could not calculate SHA-256 for %s: %s", path, exc)
        return None


def collect_file_metadata(path: str) -> Optional[Dict[str, Any]]:
    """Gather complete file metadata and SHA-256 hash for baseline initialization."""
    abs_path = os.path.abspath(path)
    if not os.path.exists(abs_path):
        return None

    is_dir = os.path.isdir(abs_path)
    sha256_hash = "DIRECTORY" if is_dir else calculate_sha256(abs_path)
    if not is_dir and sha256_hash is None:
        return None

    meta = permission_analyzer.analyze_file(abs_path) or {}
    return {
        "file_path": abs_path,
        "sha256": sha256_hash or "",
        "file_size": meta.get("file_size", 0),
        "perm_octal": readonly.octal_without_lock(abs_path, meta.get("perm_octal", "")),
        "owner": meta.get("owner", ""),
        "grp": meta.get("group", ""),
        "is_directory": 1 if is_dir else 0,
        "updated_at": time.time(),
    }


def add_to_baseline(path: str, admin_user: str = "admin", recursive: bool = True) -> Dict[str, Any]:
    """
    Explicit administrator action: compute and record trusted baseline for a file or directory.
    Does not automatically trust changes unless explicitly invoked by admin.
    """
    abs_path = os.path.abspath(path)
    if not os.path.exists(abs_path):
        return {"success": False, "error": f"Path does not exist: {abs_path}", "files_processed": 0}

    targets = []
    if os.path.isdir(abs_path):
        if recursive:
            for root, _, files in os.walk(abs_path):
                for f in files:
                    targets.append(os.path.join(root, f))
        else:
            for entry in os.scandir(abs_path):
                if entry.is_file():
                    targets.append(entry.path)
    else:
        targets.append(abs_path)

    added = 0
    errors = []
    for target in targets:
        meta = collect_file_metadata(target)
        if meta and meta.get("sha256"):
            meta["updated_by"] = admin_user
            if db.upsert_fim_baseline(meta):
                added += 1
            else:
                errors.append(f"DB error recording: {target}")
        else:
            errors.append(f"Could not hash: {target}")

    db.add_policy_audit_log(
        action="FIM_BASELINE_INIT",
        target=abs_path,
        old_val="",
        new_val=f"{added} files hashed",
        user=admin_user,
        reason=f"Administrator initialized FIM baseline for {abs_path}"
    )

    return {
        "success": True,
        "path": abs_path,
        "files_processed": added,
        "errors": errors
    }


def remove_from_baseline(path: str, admin_user: str = "admin") -> bool:
    """Explicit administrator action: remove file from monitored baseline."""
    abs_path = os.path.abspath(path)
    deleted = db.delete_fim_baseline(abs_path)
    if deleted:
        db.add_policy_audit_log(
            action="FIM_BASELINE_REMOVE",
            target=abs_path,
            old_val="monitored",
            new_val="unmonitored",
            user=admin_user,
            reason=f"Administrator removed {abs_path} from FIM baseline"
        )
    return deleted


def check_file_against_baseline(path: str, operation: str = None) -> Optional[Dict[str, Any]]:
    """
    Compare current state of a single file with approved baseline.
    Returns None if file is not in baseline.
    Returns anomaly details if mismatch or drift is found.
    """
    abs_path = os.path.abspath(path)
    baseline_rows = db.get_fim_baseline(abs_path)
    if not baseline_rows:
        return None

    baseline = baseline_rows[0]
    expected_hash = baseline["sha256"]

    # Check for deletion
    if operation == "DELETE" or not os.path.exists(abs_path):
        return {
            "file_path": abs_path,
            "status": "FILE_DELETED",
            "previous_hash": expected_hash,
            "current_hash": None,
            "reason": f"Monitored baseline file was deleted: {abs_path}",
            "timestamp": time.time(),
        }

    # If it is a directory in baseline
    if baseline.get("is_directory"):
        return {
            "file_path": abs_path,
            "status": "MATCH",
            "previous_hash": expected_hash,
            "current_hash": expected_hash,
            "timestamp": time.time(),
        }

    # Calculate current hash
    current_hash = calculate_sha256(abs_path)
    if current_hash is None:
        return {
            "file_path": abs_path,
            "status": "INACCESSIBLE",
            "previous_hash": expected_hash,
            "current_hash": None,
            "reason": f"Baseline file exists but cannot be read/hashed: {abs_path}",
            "timestamp": time.time(),
        }

    # Detect hash mismatch
    if current_hash != expected_hash:
        return {
            "file_path": abs_path,
            "status": "HASH_MISMATCH",
            "previous_hash": expected_hash,
            "current_hash": current_hash,
            "reason": f"Content SHA-256 altered: {abs_path} (baseline: {expected_hash[:12]}..., current: {current_hash[:12]}...)",
            "timestamp": time.time(),
        }

    # Detect permission / ownership drift
    meta = permission_analyzer.analyze_file(abs_path)
    if meta:
        cur_perm = readonly.octal_without_lock(abs_path, meta.get("perm_octal", ""))
        base_perm = baseline.get("perm_octal", "")
        cur_owner = meta.get("owner", "")
        base_owner = baseline.get("owner", "")

        if (base_perm and cur_perm != base_perm) or (base_owner and cur_owner != base_owner):
            return {
                "file_path": abs_path,
                "status": "METADATA_DRIFT",
                "previous_hash": expected_hash,
                "current_hash": current_hash,
                "baseline_perm": base_perm,
                "current_perm": cur_perm,
                "baseline_owner": base_owner,
                "current_owner": cur_owner,
                "reason": f"Permission/ownership drift on {abs_path} (perm: {base_perm}->{cur_perm}, owner: {base_owner}->{cur_owner})",
                "timestamp": time.time(),
            }

    return {
        "file_path": abs_path,
        "status": "MATCH",
        "previous_hash": expected_hash,
        "current_hash": current_hash,
        "timestamp": time.time(),
    }


def run_full_fim_scan() -> Dict[str, Any]:
    """
    On-demand or scheduled verification of all baseline files against the real filesystem.
    Produces scan audit record in fim_scans.
    """
    baseline_entries = db.get_fim_baseline()
    total = len(baseline_entries)
    mismatches = 0
    missing = 0
    drifts = 0
    details = []

    for entry in baseline_entries:
        path = entry["file_path"]
        result = check_file_against_baseline(path)
        if result and result.get("status") in ("HASH_MISMATCH", "FILE_DELETED", "METADATA_DRIFT", "INACCESSIBLE"):
            st = result.get("status")
            if st == "HASH_MISMATCH":
                mismatches += 1
            elif st == "FILE_DELETED":
                missing += 1
            elif st == "METADATA_DRIFT":
                drifts += 1
            details.append(result)

    scan_status = "VIOLATIONS_FOUND" if (mismatches > 0 or missing > 0 or drifts > 0) else "CLEAN"
    summary_text = f"Scanned {total} baseline files: {mismatches} mismatches, {missing} missing, {drifts} metadata drifts."

    scan_id = db.record_fim_scan({
        "timestamp": time.time(),
        "total_files": total,
        "mismatches": mismatches,
        "missing_files": missing,
        "metadata_drifts": drifts,
        "status": scan_status,
        "summary": summary_text,
    })

    return {
        "scan_id": scan_id,
        "timestamp": time.time(),
        "total_files": total,
        "mismatches": mismatches,
        "missing_files": missing,
        "metadata_drifts": drifts,
        "status": scan_status,
        "summary": summary_text,
        "violations": details
    }
