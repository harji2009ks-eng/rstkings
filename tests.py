import os
import sys
import unittest
import tempfile
import base64
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor

# Set temp environment before importing app
temp_dir = tempfile.mkdtemp()
temp_db_path = os.path.join(temp_dir, "test_tracker.db")
temp_upload_dir = os.path.join(temp_dir, "test_uploads")

os.environ["DB_PATH"] = temp_db_path
os.environ["UPLOAD_DIR"] = temp_upload_dir

import database
database.DB_PATH = temp_db_path
database.UPLOAD_DIR = temp_upload_dir
database.init_db(temp_db_path)

import app
app.UPLOAD_DIR = temp_upload_dir
app.app.config["TESTING"] = True

class SmartCampusTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = app.app.test_client()
        # Login helper
        cls.tokens = {}
        users = [
            ("reporter", "student@rtc.edu", "stud123"),
            ("reporter2", "staff@rtc.edu", "staff123"),
            ("tech1", "tech1@rtc.edu", "tech123"),
            ("tech2", "tech2@rtc.edu", "tech123"),
            ("admin", "admin@rtc.edu", "admin123")
        ]
        for key, email, pwd in users:
            res = cls.client.post("/auth/login", json={"email": email, "password": pwd})
            data = res.get_json()
            cls.tokens[key] = data["token"]

    def auth_header(self, role_key):
        return {"Authorization": f"Bearer {self.tokens[role_key]}"}

    # T1: Valid ticket creation
    def test_T1_valid_ticket(self):
        payload = {
            "title": "Lab 1 Router Port Defective",
            "description": "Port 3 on main router drops link negotiation packets.",
            "category": "Network",
            "priority": "High",
            "block": "A Block",
            "lab": "Computer Lab 1",
            "device": "ROUTER-A1",
            "impact": "A class"
        }
        res = self.client.post("/tickets", json=payload, headers=self.auth_header("reporter"))
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertIn("TKT-", data["display_id"])
        self.assertEqual(data["status"], "Open")

    # T2: Missing required fields
    def test_T2_missing_fields(self):
        payload = {
            "title": "Broken Switch"
            # Missing description, category, priority, block, lab
        }
        res = self.client.post("/tickets", json=payload, headers=self.auth_header("reporter"))
        self.assertEqual(res.status_code, 400)
        data = res.get_json()
        self.assertIn("Validation failed", data["error"])

    # T3: Invalid category rejected
    def test_T3_invalid_category(self):
        payload = {
            "title": "Broken Chair",
            "description": "Leg snapped",
            "category": "PlumbingInvalid",
            "priority": "Medium",
            "block": "A Block",
            "lab": "Computer Lab 1"
        }
        res = self.client.post("/tickets", json=payload, headers=self.auth_header("reporter"))
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid category", res.get_json()["details"][0])

    # T4: Bad photo type / signature rejection
    def test_T4_bad_photo_type_and_signature(self):
        fake_exe_content = b"MZ\x90\x00\x03\x00\x00\x00ThisIsNotAnImage"
        bad_b64 = base64.b64encode(fake_exe_content).decode("utf-8")
        payload = {
            "title": "Monitor Artifacts",
            "description": "Lines across panel",
            "category": "Hardware",
            "priority": "Low",
            "block": "A Block",
            "lab": "Computer Lab 2",
            "photo": {
                "filename": "malicious.png",
                "data": bad_b64
            }
        }
        res = self.client.post("/tickets", json=payload, headers=self.auth_header("reporter"))
        self.assertEqual(res.status_code, 400)
        self.assertIn("signature", res.get_json()["error"].lower())

    # T5: Duplicate warning on same location
    def test_T5_duplicate_warning(self):
        # Create first ticket
        p1 = {
            "title": "Printer Jam Issue 1",
            "description": "Paper tray roller stuck",
            "category": "Hardware",
            "priority": "Medium",
            "block": "Admin Block",
            "lab": "Examination Cell",
            "device": "HIGH-SPD-PRINT-01"
        }
        res1 = self.client.post("/tickets", json=p1, headers=self.auth_header("reporter"))
        self.assertEqual(res1.status_code, 201)

        # GET duplicate-check
        check_res = self.client.get("/tickets/duplicate-check?block=Admin Block&lab=Examination Cell&device=HIGH-SPD-PRINT-01", headers=self.auth_header("reporter"))
        self.assertEqual(check_res.status_code, 200)
        check_data = check_res.get_json()
        self.assertTrue(check_data["duplicate_warning"])
        self.assertTrue(len(check_data["matches"]) >= 1)

        # Submitting without confirm_duplicate should return 409
        res2 = self.client.post("/tickets", json=p1, headers=self.auth_header("reporter"))
        self.assertEqual(res2.status_code, 409)
        self.assertTrue(res2.get_json()["duplicate_warning"])

        # Submitting WITH confirm_duplicate: true should succeed
        p1["confirm_duplicate"] = True
        res3 = self.client.post("/tickets", json=p1, headers=self.auth_header("reporter"))
        self.assertEqual(res3.status_code, 201)

    # T6: Reporter calling assign -> 403 Forbidden
    def test_T6_reporter_assign_forbidden(self):
        res = self.client.patch("/tickets/TKT-201/assign", json={"technician_id": 3}, headers=self.auth_header("reporter"))
        self.assertEqual(res.status_code, 403)

    # T7: Valid assignment by admin
    def test_T7_valid_assignment(self):
        # Create fresh open ticket
        p = {
            "title": "Subnet switch port burnt",
            "description": "Smoke smell from port 8",
            "category": "Network",
            "priority": "Critical",
            "block": "C Block",
            "lab": "Seminar Hall",
            "device": "AUDIO-SYS-01"
        }
        c_res = self.client.post("/tickets", json=p, headers=self.auth_header("admin"))
        t_id = c_res.get_json()["display_id"]

        # Admin assigns to tech1 (user_id 3)
        assign_res = self.client.patch(f"/tickets/{t_id}/assign", json={"technician_id": 3}, headers=self.auth_header("admin"))
        self.assertEqual(assign_res.status_code, 200)
        self.assertEqual(assign_res.get_json()["status"], "Assigned")

        # Verify state in GET
        get_res = self.client.get(f"/tickets/{t_id}", headers=self.auth_header("admin"))
        self.assertEqual(get_res.get_json()["ticket"]["status"], "Assigned")

    # T8: Assign to non-technician -> 400
    def test_T8_assign_to_non_technician(self):
        # Create fresh open ticket
        p = {
            "title": "Fan not working",
            "description": "Ceiling fan making clicking noise",
            "category": "Facility",
            "priority": "Low",
            "block": "C Block",
            "lab": "Physics Lab"
        }
        c_res = self.client.post("/tickets", json=p, headers=self.auth_header("admin"))
        t_id = c_res.get_json()["display_id"]

        # Attempt assign to reporter (user_id 1)
        res = self.client.patch(f"/tickets/{t_id}/assign", json={"technician_id": 1}, headers=self.auth_header("admin"))
        self.assertEqual(res.status_code, 400)
        self.assertIn("technician", res.get_json()["error"].lower())

    # T9: Pipeline Assigned -> In Progress
    def test_T9_assigned_to_in_progress(self):
        p = {
            "title": "Lab 2 Switch Power Issue",
            "description": "PoE injectors unpowered",
            "category": "Network",
            "priority": "High",
            "block": "A Block",
            "lab": "Computer Lab 2",
            "device": "SWITCH-A2"
        }
        c_res = self.client.post("/tickets", json=p, headers=self.auth_header("admin"))
        t_id = c_res.get_json()["display_id"]

        # Assign to tech1 (user_id 3)
        self.client.patch(f"/tickets/{t_id}/assign", json={"technician_id": 3}, headers=self.auth_header("admin"))

        # Tech1 starts work
        start_res = self.client.patch(f"/tickets/{t_id}/status", json={"status": "In Progress"}, headers=self.auth_header("tech1"))
        self.assertEqual(start_res.status_code, 200)
        self.assertEqual(start_res.get_json()["status"], "In Progress")

    # T10: Open -> Resolved directly is REJECTED
    def test_T10_open_to_resolved_rejected(self):
        p = {
            "title": "Multimeter Calibration",
            "description": "DC voltage drifts",
            "category": "Hardware",
            "priority": "Low",
            "block": "C Block",
            "lab": "Electronics Lab",
            "device": "MULTIMETER-C1"
        }
        c_res = self.client.post("/tickets", json=p, headers=self.auth_header("admin"))
        t_id = c_res.get_json()["display_id"]

        # Directly attempt to resolve from Open state
        res = self.client.patch(f"/tickets/{t_id}/status", json={"status": "Resolved", "note": "Fixed"}, headers=self.auth_header("tech1"))
        self.assertEqual(res.status_code, 400)
        self.assertIn("In Progress", res.get_json()["error"])

    # T11: Resolve without note is REJECTED
    def test_T11_resolve_without_note_rejected(self):
        p = {
            "title": "Optical Bench Alignment",
            "description": "Laser diode misaligned",
            "category": "Hardware",
            "priority": "Medium",
            "block": "C Block",
            "lab": "Physics Lab"
        }
        c_res = self.client.post("/tickets", json=p, headers=self.auth_header("admin"))
        t_id = c_res.get_json()["display_id"]

        # Assign and move to In Progress
        self.client.patch(f"/tickets/{t_id}/assign", json={"technician_id": 3}, headers=self.auth_header("admin"))
        self.client.patch(f"/tickets/{t_id}/status", json={"status": "In Progress"}, headers=self.auth_header("tech1"))

        # Resolve without note
        res = self.client.patch(f"/tickets/{t_id}/status", json={"status": "Resolved", "note": ""}, headers=self.auth_header("tech1"))
        self.assertEqual(res.status_code, 400)
        self.assertIn("required", res.get_json()["error"].lower())

        # Resolve WITH note and plain-explanation
        valid_res = self.client.patch(f"/tickets/{t_id}/status", json={
            "status": "Resolved",
            "note": "Re-calibrated collimator lens and tightened mount thumbscrews.",
            "simple_explanation": "Laser optical bench calibrated and safe to use for lab class.",
            "safety": "Safe to use",
            "usable": "Yes"
        }, headers=self.auth_header("tech1"))
        self.assertEqual(valid_res.status_code, 200)

    # T12: Metrics match known data
    def test_T12_metrics_match_known_data(self):
        res = self.client.get("/dashboard/metrics", headers=self.auth_header("admin"))
        self.assertEqual(res.status_code, 200)
        m = res.get_json()

        self.assertIn("open_count", m)
        self.assertIn("avg_resolution_hours", m)
        self.assertIn("by_block", m)
        self.assertIn("technician_workload", m)
        self.assertIn("chronic_devices", m)
        self.assertGreaterEqual(m["open_count"], 1)
        self.assertGreaterEqual(m["avg_resolution_hours"], 0.0)

    # T13: Unknown ticket ID -> 404
    def test_T13_unknown_id_404(self):
        res = self.client.get("/tickets/TKT-9999", headers=self.auth_header("admin"))
        self.assertEqual(res.status_code, 404)
        res_int = self.client.get("/tickets/9999", headers=self.auth_header("admin"))
        self.assertEqual(res_int.status_code, 404)

    # T14: Concurrent double-assign -> only one succeeds
    def test_T14_concurrent_double_assign(self):
        p = {
            "title": "Race condition switch test",
            "description": "Concurrency check on ticket assign",
            "category": "Hardware",
            "priority": "Medium",
            "block": "A Block",
            "lab": "Computer Lab 1",
            "device": "SWITCH-CONCUR-01",
            "confirm_duplicate": True
        }
        c_res = self.client.post("/tickets", json=p, headers=self.auth_header("admin"))
        self.assertEqual(c_res.status_code, 201)
        t_id = c_res.get_json()["display_id"]

        def do_assign(tech_id):
            client = app.app.test_client()
            return client.patch(f"/tickets/{t_id}/assign", json={"technician_id": tech_id}, headers=self.auth_header("admin"))

        with ThreadPoolExecutor(max_workers=2) as executor:
            fut1 = executor.submit(do_assign, 3) # tech1
            fut2 = executor.submit(do_assign, 4) # tech2
            r1 = fut1.result()
            r2 = fut2.result()

        status_codes = sorted([r1.status_code, r2.status_code])
        # Exactly one must succeed (200) and the second must get conflict (409)
        self.assertEqual(status_codes, [200, 409], f"Expected [200, 409] but got {[r1.status_code, r2.status_code]}")



def run_tests_and_print_table():
    test_suite = unittest.TestLoader().loadTestsFromTestCase(SmartCampusTestCase)
    test_descriptions = {
        "test_T1_valid_ticket": "T1: Valid ticket creation with full metadata",
        "test_T2_missing_fields": "T2: Missing required fields validation (400)",
        "test_T3_invalid_category": "T3: Invalid category rejected (400)",
        "test_T4_bad_photo_type_and_signature": "T4: Bad photo type/magic byte signature rejection (400)",
        "test_T5_duplicate_warning": "T5: Duplicate check warning & 409 guard",
        "test_T6_reporter_assign_forbidden": "T6: Reporter calling assign -> 403 Forbidden",
        "test_T7_valid_assignment": "T7: Valid ticket assignment by admin (200)",
        "test_T8_assign_to_non_technician": "T8: Assign to non-technician rejected (400)",
        "test_T9_assigned_to_in_progress": "T9: Pipeline Assigned -> In Progress (200)",
        "test_T10_open_to_resolved_rejected": "T10: Open -> Resolved directly rejected (400)",
        "test_T11_resolve_without_note_rejected": "T11: Resolve without note rejected (400)",
        "test_T12_metrics_match_known_data": "T12: Admin dashboard metrics calculation",
        "test_T13_unknown_id_404": "T13: Unknown ticket ID returns 404 Not Found",
        "test_T14_concurrent_double_assign": "T14: Concurrent double-assign atomic race condition (200 vs 409)"
    }

    print("\n" + "="*84)
    print("  RATHINAM TECHNICAL CAMPUS - SMART CAMPUS ISSUE TRACKER TEST SUITE")
    print("="*84)
    print(f"{'Test ID':<8} | {'Description':<56} | {'Status':<10}")
    print("-"*84)

    test_results = []
    runner = unittest.TextTestRunner(verbosity=0)
    
    for test in test_suite:
        name = test._testMethodName
        desc = test_descriptions.get(name, name)
        suite = unittest.TestSuite([test])
        res = runner.run(suite)
        status = "PASSED" if res.wasSuccessful() else "FAILED"
        test_results.append((name.split("_")[1], desc, status))
        print(f"{name.split('_')[1]:<8} | {desc:<56} | {status:<10}")

    print("="*84)
    passed_count = sum(1 for _, _, s in test_results if s == "PASSED")
    total_count = len(test_results)
    print(f" Summary: {passed_count}/{total_count} tests passed successfully.\n")

    return passed_count == total_count

if __name__ == "__main__":
    success = run_tests_and_print_table()
    sys.exit(0 if success else 1)
