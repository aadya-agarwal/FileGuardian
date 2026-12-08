"""
FileGuardian 2.0 – Feature Verification Test Suite
Tests:
- File Integrity Monitoring (FIM SHA-256 calculation, baselining, hash mismatch, deletion, drift)
- Process Attribution (exe, ppid, parent_name, attribution source & confidence)
- Security Incidents (correlation, grouping criteria, timeline, facts vs inferences)
- Configurable Protection Policies (persistence, validation, policy audit trail)
- Alert Acknowledgement (triage status updates, history logging)
- Forensics & Evidence Export (CSV, JSON, anti-formula injection sanitization)
- Performance Benchmarking (percentiles, latency, throughput, resource tracking)
"""
import os
import sys
import time
import json
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database import db
from core import fim, incident_manager, policy_engine, exporter, benchmarking, process_attribution
from app import app as flask_app
from core.security import csrf_token


class TestFileGuardianV2Features(unittest.TestCase):

    def setUp(self):
        db.init_db()
        policy_engine.refresh_rules_from_db()
        self.app_client = flask_app.test_client()

    # ─── FIM Tests ────────────────────────────────────────────────────────────

    def test_fim_sha256_calculation(self):
        with tempfile.NamedTemporaryFile("w+", delete=False) as f:
            f.write("FileGuardian 2.0 Secure Content Test")
            temp_path = f.name
        try:
            h1 = fim.calculate_sha256(temp_path)
            self.assertIsNotNone(h1)
            self.assertEqual(len(h1), 64)

            # Change content
            with open(temp_path, "a") as f:
                f.write(" -- Tampered Alteration")
            h2 = fim.calculate_sha256(temp_path)
            self.assertNotEqual(h1, h2)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def test_fim_baseline_and_tampering_detection(self):
        with tempfile.NamedTemporaryFile("w+", delete=False) as f:
            f.write("Authorized Baseline Content")
            temp_path = f.name
        try:
            # 1. Add to baseline
            res = fim.add_to_baseline(temp_path, admin_user="sec_admin")
            self.assertTrue(res["success"])
            self.assertEqual(res["files_processed"], 1)

            # Baseline verification (clean)
            check_clean = fim.check_file_against_baseline(temp_path)
            self.assertEqual(check_clean["status"], "MATCH")

            # 2. Unauthorized Tampering
            with open(temp_path, "w") as f:
                f.write("Unauthorized Malicious Modification")

            check_tampered = fim.check_file_against_baseline(temp_path)
            self.assertEqual(check_tampered["status"], "HASH_MISMATCH")
            self.assertIsNotNone(check_tampered["previous_hash"])
            self.assertIsNotNone(check_tampered["current_hash"])
            self.assertNotEqual(check_tampered["previous_hash"], check_tampered["current_hash"])

            # 3. Policy Engine Evaluation
            ev = {
                "timestamp": time.time(),
                "file_path": temp_path,
                "operation": "MODIFY",
                "fim_anomaly": check_tampered["status"],
                "prev_sha256": check_tampered["previous_hash"],
                "sha256": check_tampered["current_hash"],
            }
            res_policy = policy_engine.evaluate_event(ev)
            self.assertEqual(res_policy["status"], "SUSPICIOUS")
            self.assertEqual(res_policy["severity"], "CRITICAL")
            self.assertEqual(res_policy["rule_id"], "FIM_HASH_MISMATCH")

            # 4. Baseline Removal
            rem = fim.remove_from_baseline(temp_path)
            self.assertTrue(rem)
            self.assertIsNone(fim.check_file_against_baseline(temp_path))
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def test_fim_full_scan(self):
        scan_report = fim.run_full_fim_scan()
        self.assertIn("status", scan_report)
        self.assertIn("total_files", scan_report)
        self.assertGreaterEqual(scan_report["total_files"], 0)

    # ─── Process Attribution Tests ────────────────────────────────────────────

    def test_process_attribution_evidence_structure(self):
        # Calling process should have real details
        cur_info = process_attribution.get_current_process_info()
        self.assertEqual(cur_info["pid"], os.getpid())
        self.assertIn("attribution_source", cur_info)
        self.assertIn("attribution_confidence", cur_info)
        self.assertTrue("VERIFIED" in cur_info["attribution_confidence"])

        # Unattributed process lookup should report UNVERIFIED transparently
        empty_info = process_attribution.get_process_info(None)
        self.assertIsNone(empty_info["pid"])
        self.assertEqual(empty_info["process_name"], "unattributed")
        self.assertEqual(empty_info["attribution_source"], "watchdog_unattributed")
        self.assertEqual(empty_info["attribution_confidence"], "UNVERIFIED")

    # ─── Incident Management Tests ────────────────────────────────────────────

    def test_incident_grouping_and_timeline(self):
        # Insert suspicious event
        ev = {
            "timestamp": time.time(),
            "file_path": "/home/aadya/FileGuardianDemo/secret_db.key",
            "operation": "MODIFY",
            "status": "SUSPICIOUS",
            "severity": "CRITICAL",
            "rule_id": "FIM_HASH_MISMATCH",
            "reason": "Hash mismatch detected on critical asset",
            "source": "watchdog",
            "pid": os.getpid(),
            "process_name": "python",
            "username": "aadya",
            "uid": 1000,
            "attribution_source": "proc_scan",
            "attribution_confidence": "LOW (/proc scan)",
        }
        row_id = db.insert_event(ev)
        ev["id"] = row_id

        # Process incident grouping
        inc_id = incident_manager.process_event_for_incidents(ev)
        self.assertIsNotNone(inc_id)
        self.assertTrue(inc_id.startswith("INC-"))

        # Verify timeline
        detail = incident_manager.get_incident_timeline(inc_id)
        self.assertIsNotNone(detail)
        self.assertEqual(detail["incident_id"], inc_id)
        self.assertEqual(detail["severity"], "CRITICAL")
        self.assertGreaterEqual(len(detail["timeline"]), 1)

        first_tl = detail["timeline"][0]
        self.assertIn("observed_facts", first_tl)
        self.assertIn("inferred_relationship", first_tl)
        self.assertEqual(first_tl["observed_facts"]["pid"], os.getpid())

        # Update status
        updated = db.update_incident_status(inc_id, "INVESTIGATING")
        self.assertTrue(updated)
        self.assertEqual(db.get_incident_detail(inc_id)["status"], "INVESTIGATING")

    # ─── Alert Triage & Acknowledgement Tests ─────────────────────────────────

    def test_alert_acknowledgement_workflow(self):
        ev = {
            "timestamp": time.time(),
            "file_path": "/tmp/triage_alert.txt",
            "operation": "CREATE",
            "status": "SUSPICIOUS",
            "severity": "HIGH",
            "rule_id": "SENSITIVE_EXT",
            "reason": "Sensitive file extension access",
            "source": "test",
            "ack_status": "UNACKNOWLEDGED",
        }
        event_id = db.insert_event(ev)
        self.assertGreater(event_id, 0)

        # Acknowledge via API
        res = self.app_client.post(f"/api/alerts/{event_id}/ack", json={
            "status": "ACKNOWLEDGED",
            "user": "sec_analyst_1",
            "notes": "Reviewed and confirmed benign testing",
        }, headers={"X-CSRF-Token": csrf_token()})
        self.assertEqual(res.status_code, 200)

        # Check DB update
        ev_updated = db.get_event_by_id(event_id)
        self.assertEqual(ev_updated["ack_status"], "ACKNOWLEDGED")
        # The "user" sent in the request body is ignored: the audit trail records the
        # authenticated identity ("local" here, since feature tests run with auth off).
        self.assertEqual(ev_updated["ack_by"], "local")

        # Check audit trail
        history = db.get_acknowledgement_history(event_id=event_id)
        self.assertGreaterEqual(len(history), 1)
        self.assertEqual(history[0]["new_status"], "ACKNOWLEDGED")

    # ─── Policy Config & Audit Trail Tests ────────────────────────────────────

    def test_policy_config_persistence_and_audit(self):
        # Update config via DB
        ok = db.set_policy_config("repeated_access_threshold", 15, user="admin_lead", reason="Elevated during load test")
        self.assertTrue(ok)

        cfg = db.get_policy_config()
        self.assertEqual(int(cfg["repeated_access_threshold"]), 15)

        # Verify audit logs
        logs = db.get_policy_audit_logs(limit=5)
        matching = [l for l in logs if l["target"] == "repeated_access_threshold"]
        self.assertGreaterEqual(len(matching), 1)
        self.assertEqual(matching[0]["user"], "admin_lead")
        self.assertEqual(matching[0]["new_value"], "15")

    # ─── Forensics & Export Tests ─────────────────────────────────────────────

    def test_exporter_security_and_formats(self):
        # Formula injection test
        malicious_input = "=cmd|' /C calc'!A0"
        sanitized = exporter.sanitize_csv_cell(malicious_input)
        self.assertTrue(sanitized.startswith("'="))

        # CSV and JSON exports
        csv_ev = exporter.export_events_csv(limit=5)
        self.assertIn("Event ID,Timestamp ISO,File Path", csv_ev)

        json_ev = exporter.export_events_json(limit=5)
        parsed = json.loads(json_ev)
        self.assertIn("events", parsed)

        csv_inc = exporter.export_incidents_csv()
        self.assertIn("Incident ID,Title,Severity", csv_inc)

        csv_fim = exporter.export_fim_csv()
        self.assertIn("File Path,Approved SHA-256", csv_fim)

    # ─── Benchmark Engine Tests ───────────────────────────────────────────────

    def test_benchmark_execution(self):
        results = benchmarking.run_benchmark(num_events=50)
        self.assertIn("results", results)
        res_data = results["results"]
        self.assertEqual(res_data["total_events"], 50)
        self.assertEqual(res_data["dropped_count"], 0)
        self.assertGreater(res_data["events_per_second"], 0)
        self.assertIn("latency_ms", res_data)
        self.assertIn("p50", res_data["latency_ms"])
        self.assertIn("p95", res_data["latency_ms"])
        self.assertIn("p99", res_data["latency_ms"])
        self.assertIn("system_resources", res_data)


if __name__ == "__main__":
    unittest.main()
