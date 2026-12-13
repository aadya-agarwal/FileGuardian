"""
FileGuardian End-to-End Functional Live Test
Tests real filesystem activity:
1. CREATE file
2. Initialize FIM cryptographic baseline
3. MODIFY file with unauthorized content (triggers FIM_HASH_MISMATCH)
4. RENAME file
5. CHMOD 0777 (triggers PERMISSION_DRIFT)
6. REPEATED_ACCESS burst
7. SENSITIVE_EXT (.pem) creation
8. PROTECTED_DELETE deletion
9. Incident grouping and forensic timeline creation
"""
import os
os.environ.setdefault("FILEGUARDIAN_AUTH", "off")   # feature checks run without signing in
import sys
import time
import logging

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import conftest  # noqa: F401  (first: a temporary data folder, never the real database in ./data)
import config
from database import db
from core import monitor, policy_engine, fim

logging.basicConfig(level=logging.INFO)


def run_e2e():
    print("=" * 60)
    print("  FileGuardian End-to-End Live Functionality Test")
    print("=" * 60)

    db.init_db()
    policy_engine.refresh_rules_from_db()

    demo_dir = config.DEMO_DIR  # honours FILEGUARDIAN_WATCH_DIR, so CI never touches ~/
    os.makedirs(demo_dir, exist_ok=True)

    print(f"[*] Starting live monitor on: {demo_dir}")
    monitor.start_monitoring(demo_dir)
    time.sleep(0.5)

    test_file = os.path.join(demo_dir, "e2e_document.txt")
    renamed_file = os.path.join(demo_dir, "e2e_renamed.txt")
    secret_key = os.path.join(demo_dir, "server_key.pem")

    # 1. CREATE
    print("[*] 1. Creating file:", test_file)
    with open(test_file, "w") as f:
        f.write("FileGuardian E2E initial trusted content.\n")
    time.sleep(0.3)

    # 2. FIM BASELINE
    print("[*] 2. Establishing FIM cryptographic baseline on file...")
    fim_res = fim.add_to_baseline(test_file, admin_user="sec_admin")
    print(f"    -> SHA-256 baseline computed: {fim.calculate_sha256(test_file)[:16]}…")
    time.sleep(0.2)

    # 3. UNAUTHORIZED TAMPERING (FIM_HASH_MISMATCH)
    print("[*] 3. Simulating unauthorized file tampering (FIM violation)...")
    with open(test_file, "a") as f:
        f.write("MALICIOUS PAYLOAD INJECTION\n")
    time.sleep(0.4)

    # 4. RENAME
    print("[*] 4. Renaming file to:", renamed_file)
    if os.path.exists(renamed_file):
        os.remove(renamed_file)
    os.rename(test_file, renamed_file)
    time.sleep(0.3)

    # 5. CHMOD (Permission drift to world-writable 0777)
    print("[*] 5. Changing permissions (chmod 0777 world-writable drift)...")
    os.chmod(renamed_file, 0o777)
    time.sleep(0.3)

    # 6. REPEATED ACCESS BURST
    print("[*] 6. Bursting 12 modifications to trigger REPEATED_ACCESS...")
    for i in range(12):
        with open(renamed_file, "a") as f:
            f.write(f"Burst line {i}\n")
        time.sleep(0.02)
    time.sleep(0.5)

    # 7. SENSITIVE EXTENSION & PROTECTED DELETE
    print("[*] 7. Creating sensitive extension file (.pem)...")
    config.PROTECTED_FILES.append(os.path.abspath(secret_key))
    with open(secret_key, "w") as f:
        f.write("-----BEGIN PRIVATE KEY-----\nTEST_KEY\n-----END PRIVATE KEY-----\n")
    time.sleep(0.3)

    print("[*] 8. Deleting protected sensitive file...")
    os.remove(secret_key)
    time.sleep(0.5)

    monitor.stop_monitoring()

    # Query results
    print("\n" + "=" * 60)
    print("  Database Persistence & Policy Verification Results")
    print("=" * 60)

    events = db.get_events(limit=40)
    print(f"Total Database Events Recorded: {len(events)}")

    suspicious_events = [e for e in events if e.get("status") == "SUSPICIOUS"]
    print(f"Total Suspicious Violations Triggered: {len(suspicious_events)}")

    rule_ids = set(e.get("rule_id") for e in suspicious_events if e.get("rule_id"))
    print(f"Triggered Rule IDs: {rule_ids}")

    incidents = db.get_incidents(limit=10)
    print(f"Security Incidents Correlated: {len(incidents)}")

    for e in events[:10]:
        print(f"  [{e['status']:<10}] {e['operation']:<8} {os.path.basename(e['file_path']):<20} rule={e.get('rule_id') or '—':<18} reason={e.get('reason') or '—'}")

    print("=" * 60)
    # Clean up test files
    if os.path.exists(renamed_file):
        os.remove(renamed_file)
    fim.remove_from_baseline(test_file)

    return len(events) > 0 and len(suspicious_events) > 0 and len(incidents) > 0


if __name__ == "__main__":
    success = run_e2e()
    sys.exit(0 if success else 1)
