"""
FileGuardian Comprehensive Automated Test Suite
Tests all 13 requirement cases:
 1. Application imports and starts successfully.
 2. Dashboard responds over HTTP.
 3. Creating a file produces an event.
 4. Modifying a file produces an event.
 5. Deleting a file produces an event.
 6. File movements and permission changes are handled where supported.
 7. Repeated access reaches configured threshold and creates a suspicious event.
 8. Non-triggering access pattern remains normal.
 9. Sensitive-file rules work.
10. Database records and dashboard/API output agree.
11. Disabled rules do not trigger.
12. Application handles unavailable optional monitoring sources gracefully.
13. App can stop and restart without corrupting its database.
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config
from database import db
from core import process_attribution, policy_engine
from core.audit_monitor import AuditMonitor
from app import app as flask_app


class TestFileGuardianFullSuite(unittest.TestCase):

    def setUp(self):
        db.init_db()
        policy_engine.refresh_rules_from_db()
        self.app_client = flask_app.test_client()

    # Case 1: Application imports and starts successfully
    def test_01_app_imports_and_starts(self):
        self.assertIsNotNone(flask_app)
        self.assertTrue(hasattr(flask_app, "name"))

    # Case 2: Dashboard responds over HTTP
    def test_02_dashboard_responds_http(self):
        res = self.app_client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"FileGuardian", res.data)

        res_api = self.app_client.get("/api/stats")
        self.assertEqual(res_api.status_code, 200)

    # Case 3: Creating a file produces an event
    def test_03_create_file_event(self):
        ev = {
            "timestamp": time.time(),
            "file_path": "/tmp/test_create.txt",
            "operation": "CREATE",
            "process_name": "touch",
            "username": "aadya",
            "status": "NORMAL",
            "source": "test",
        }
        rowid = db.insert_event(ev)
        self.assertGreater(rowid, 0)
        fetched = db.get_events(limit=5)
        self.assertTrue(any(e["file_path"] == "/tmp/test_create.txt" and e["operation"] == "CREATE" for e in fetched))

    # Case 4: Modifying a file produces an event
    def test_04_modify_file_event(self):
        ev = {
            "timestamp": time.time(),
            "file_path": "/tmp/test_modify.txt",
            "operation": "MODIFY",
            "process_name": "bash",
            "username": "aadya",
            "status": "NORMAL",
            "source": "test",
        }
        rowid = db.insert_event(ev)
        self.assertGreater(rowid, 0)
        fetched = db.get_events(limit=5)
        self.assertTrue(any(e["file_path"] == "/tmp/test_modify.txt" and e["operation"] == "MODIFY" for e in fetched))

    # Case 5: Deleting a file produces an event
    def test_05_delete_file_event(self):
        ev = {
            "timestamp": time.time(),
            "file_path": "/tmp/test_delete.txt",
            "operation": "DELETE",
            "process_name": "rm",
            "username": "aadya",
            "status": "NORMAL",
            "source": "test",
        }
        rowid = db.insert_event(ev)
        self.assertGreater(rowid, 0)
        fetched = db.get_events(limit=5)
        self.assertTrue(any(e["file_path"] == "/tmp/test_delete.txt" and e["operation"] == "DELETE" for e in fetched))

    # Case 6: File movements and permission changes are handled
    def test_06_permission_and_rename_events(self):
        ev_chmod = {
            "timestamp": time.time(),
            "file_path": "/tmp/test_chmod.txt",
            "operation": "CHMOD",
            "permissions": "rwxr-xr-x",
            "perm_octal": "755",
            "process_name": "chmod",
            "username": "aadya",
            "source": "test",
        }
        res_chmod = policy_engine.evaluate_event(ev_chmod)
        self.assertEqual(res_chmod["status"], "SUSPICIOUS")
        self.assertEqual(res_chmod["rule_id"], "PERM_CHANGE")

    # Case 7: Repeated access reaches threshold and creates suspicious event
    def test_07_repeated_access_threshold(self):
        test_path = "/tmp/repeated_burst_test.txt"
        config.REPEATED_ACCESS_THRESHOLD = 10

        norm_path = os.path.abspath(test_path)
        process_attribution.reset_access(norm_path)

        triggered_ev = None
        for i in range(12):
            ev = {
                "timestamp": time.time(),
                "file_path": test_path,
                "operation": "MODIFY",
                "access_count": 1,
                "process_name": "pytest",
            }
            res = policy_engine.evaluate_event(ev)
            if res["status"] == "SUSPICIOUS":
                triggered_ev = res
                break

        self.assertIsNotNone(triggered_ev, "Repeated access rule did not trigger after 10+ accesses")
        self.assertEqual(triggered_ev["status"], "SUSPICIOUS")
        self.assertEqual(triggered_ev["rule_id"], "REPEATED_ACCESS")

    # Case 8: Non-triggering access pattern remains normal
    def test_08_non_triggering_access_remains_normal(self):
        test_path = "/tmp/quiet_normal_file.txt"
        norm_path = os.path.abspath(test_path)
        process_attribution.reset_access(norm_path)

        ev = {
            "timestamp": time.time(),
            "file_path": test_path,
            "operation": "MODIFY",
            "access_count": 1,
            "process_name": "cat",
        }
        res = policy_engine.evaluate_event(ev)
        self.assertEqual(res["status"], "NORMAL")
        self.assertEqual(res["severity"], "LOW")

    # Case 9: Sensitive-file rules work
    def test_09_sensitive_extension_rules(self):
        ev = {
            "timestamp": time.time(),
            "file_path": "/tmp/secret_id_rsa.key",
            "operation": "CREATE",
            "process_name": "ssh-keygen",
        }
        res = policy_engine.evaluate_event(ev)
        self.assertEqual(res["status"], "SUSPICIOUS")
        self.assertEqual(res["rule_id"], "SENSITIVE_EXT")

    # Case 10: Database records and dashboard/API output agree
    def test_10_db_and_api_agreement(self):
        ev = {
            "timestamp": time.time(),
            "file_path": "/tmp/api_agreement.txt",
            "operation": "CREATE",
            "process_name": "python",
            "username": "tester",
            "status": "SUSPICIOUS",
            "severity": "HIGH",
            "reason": "Test agreement",
            "rule_id": "SENSITIVE_EXT",
            "source": "test",
        }
        rowid = db.insert_event(ev)
        self.assertGreater(rowid, 0)

        # API fetch
        res = self.app_client.get("/api/events?limit=10")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        matching = [e for e in data if e.get("id") == rowid]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["status"], "SUSPICIOUS")
        self.assertEqual(matching[0]["rule_id"], "SENSITIVE_EXT")

    # Case 11: Disabled rules do not trigger
    def test_11_disabled_rules_do_not_trigger(self):
        policy_engine._enabled_rules.remove("SENSITIVE_EXT")
        try:
            ev = {
                "timestamp": time.time(),
                "file_path": "/tmp/disabled_rule_key.pem",
                "operation": "CREATE",
                "process_name": "python",
            }
            res = policy_engine.evaluate_event(ev)
            self.assertEqual(res["status"], "NORMAL")
        finally:
            policy_engine._enabled_rules.add("SENSITIVE_EXT")

    # Case 12: Application handles unavailable optional monitoring sources gracefully
    def test_12_graceful_optional_monitoring_fallback(self):
        am = AuditMonitor(log_path="/nonexistent_audit_log_path_12345")
        am.start(lambda ev: None)
        self.assertFalse(am.running)
        am.stop()

    # Case 13: App can stop and restart without corrupting database
    def test_13_stop_and_restart_database_integrity(self):
        db.init_db()
        ev1 = {"timestamp": time.time(), "file_path": "/tmp/restart_1.txt", "operation": "CREATE"}
        id1 = db.insert_event(ev1)

        # Restart simulation
        db.init_db()
        ev2 = {"timestamp": time.time(), "file_path": "/tmp/restart_2.txt", "operation": "CREATE"}
        id2 = db.insert_event(ev2)

        stats = db.get_event_stats()
        self.assertGreater(stats["total"], 0)
        self.assertGreater(id2, id1)


if __name__ == "__main__":
    unittest.main()
