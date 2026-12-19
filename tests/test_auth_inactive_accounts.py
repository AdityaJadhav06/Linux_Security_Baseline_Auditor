from tests.host_fixtures import compliant_host
from linsba.observations import ServiceStateObservation
from linsba.observations import ServiceBootObservation
"""Integration tests for AUTH-003 and full audit pipeline."""

import io
import json
import unittest
from contextlib import redirect_stdout

from linsba.checks import (
    check_auth_inactive_accounts,
    check_auth_password_age,
    check_auth_uid_zero,
)
from linsba.cli import main, run_audit
from linsba.models import FindingStatus


class TestAuthInactiveAccountsIntegration(unittest.TestCase):
    """Test suite for check_auth_inactive_accounts and full pipeline integration."""

    def setUp(self):
        self.passwd_content = (
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
            "bob:x:1001:1001:Bob:/home/bob:/bin/bash\n"
            "charlie:x:1002:1002:Charlie:/home/charlie:/bin/bash\n"
        )
        self.shadow_content = (
            "root:$6$saltsalt$secret_root_hash:19000:0:99999:7:::\n"
            "daemon:*:19000:0:99999:7:::\n"
            "alice:$6$saltsalt$secret_alice_hash:19000:1:90:7:30::\n"     # PASS (30 days)
            "bob:$6$saltsalt$secret_bob_hash:19000:1:90:7:45::\n"        # FAIL (45 days)
            "charlie:$6$saltsalt$secret_charlie_hash:19000:1:90:7:::\n"   # FAIL (unconfigured/unset)
        )

    def test_check_auth_inactive_accounts_orchestration(self):
        """Verify check_auth_inactive_accounts evaluates applicable accounts independently."""
        findings = check_auth_inactive_accounts(
            passwd_content=self.passwd_content,
            shadow_content=self.shadow_content,
        )
        self.assertEqual(len(findings), 3)
        self.assertTrue(all(f.control_id == "AUTH-003" for f in findings))

        alice = next(f for f in findings if f.details.get("username") == "alice")
        bob = next(f for f in findings if f.details.get("username") == "bob")
        charlie = next(f for f in findings if f.details.get("username") == "charlie")

        self.assertEqual(alice.status, FindingStatus.PASS)
        self.assertIn("Inactive period = 30 days", alice.observed)

        self.assertEqual(bob.status, FindingStatus.FAIL)
        self.assertIn("45 days", bob.observed)
        self.assertIsNotNone(bob.remediation)

        self.assertEqual(charlie.status, FindingStatus.FAIL)
        self.assertIn("No inactivity period configured", charlie.observed)
        self.assertIsNotNone(charlie.remediation)

    def test_check_auth_inactive_accounts_missing_shadow(self):
        """Account in passwd missing from shadow results in UNKNOWN."""
        shadow_partial = (
            "root:$6$...:19000:0:99999:7:::\n"
            "alice:$6$...:19000:1:90:7:30::\n"
            # bob and charlie missing
        )
        findings = check_auth_inactive_accounts(
            passwd_content=self.passwd_content,
            shadow_content=shadow_partial,
        )
        bob = next(f for f in findings if f.details.get("username") == "bob")
        self.assertEqual(bob.status, FindingStatus.UNKNOWN)
        self.assertIn("Unable to determine inactivity period", bob.observed)

    def test_run_audit_pipeline_contains_all_three_controls(self):
        """run_audit pipeline must execute AUTH-001, AUTH-002, AUTH-003, AUTH-004, SSH-001, SSH-002, SSH-003, SSH-004, and SERVICE-001."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.shadow_content,
        )
        # AUTH-001 (1) + AUTH-002 (3) + AUTH-003 (3) + AUTH-004 (1) + SSH-001 (1) + SSH-002 (1) + SSH-003 (1) + SSH-004 (1) + SERVICE-001 (1) = 13 findings
        self.assertEqual(len(findings), 21)

        control_ids = [f.control_id for f in findings]
        self.assertEqual(control_ids.count("AUTH-001"), 1)
        self.assertEqual(control_ids.count("AUTH-002"), 3)
        self.assertEqual(control_ids.count("AUTH-003"), 3)
        self.assertEqual(control_ids.count("AUTH-004"), 1)
        self.assertEqual(control_ids.count("SSH-001"), 1)
        self.assertEqual(control_ids.count("SSH-002"), 1)
        self.assertEqual(control_ids.count("SSH-003"), 1)
        self.assertEqual(control_ids.count("SSH-004"), 1)
        self.assertEqual(control_ids.count("SERVICE-001"), 1)

        # AUTH-001 should PASS (only root has UID 0)
        auth001 = next(f for f in findings if f.control_id == "AUTH-001")
        self.assertEqual(auth001.status, FindingStatus.PASS)

        # AUTH-002 should PASS for all 3 users (all have min=1, max=90)
        auth002 = [f for f in findings if f.control_id == "AUTH-002"]
        self.assertTrue(all(f.status == FindingStatus.PASS for f in auth002))

        # AUTH-003 should have 1 PASS (alice) and 2 FAIL (bob, charlie)
        auth003 = [f for f in findings if f.control_id == "AUTH-003"]
        statuses = {f.details.get("username"): f.status for f in auth003}
        self.assertEqual(statuses["alice"], FindingStatus.PASS)
        self.assertEqual(statuses["bob"], FindingStatus.FAIL)
        self.assertEqual(statuses["charlie"], FindingStatus.FAIL)

        # AUTH-004 should FAIL (root password is unlocked in setUp shadow)
        auth004 = next(f for f in findings if f.control_id == "AUTH-004")
        self.assertEqual(auth004.status, FindingStatus.FAIL)

    def test_cli_human_readable_output(self):
        """CLI human-readable output includes AUTH-003, AUTH-004 and remediation advice."""
        # Use run_audit directly to format output
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.shadow_content,
        )
        from linsba.cli import format_human_readable
        output = format_human_readable(findings)

        self.assertIn("[PASS] AUTH-001", output)
        self.assertIn("[PASS] AUTH-002", output)
        self.assertIn("[PASS] AUTH-003", output)
        self.assertIn("[FAIL] AUTH-003", output)
        self.assertIn("[FAIL] AUTH-004", output)
        self.assertIn("Remediation:", output)
        self.assertIn("Audit Summary: 21 finding(s)", output)

    def test_cli_json_output_includes_auth003_and_no_hash_leakage(self):
        """CLI JSON output contains structured AUTH-003 data with no credential leakage."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.shadow_content,
        )
        json_str = json.dumps([f.to_dict() for f in findings], indent=2)
        parsed = json.loads(json_str)

        auth003_items = [item for item in parsed if item["control_id"] == "AUTH-003"]
        self.assertEqual(len(auth003_items), 3)

        # Verify sensitive password hashes never leak into JSON
        self.assertNotIn("secret_root_hash", json_str)
        self.assertNotIn("secret_alice_hash", json_str)
        self.assertNotIn("secret_bob_hash", json_str)
        self.assertNotIn("secret_charlie_hash", json_str)

    def test_cli_main_exit_code_with_failures(self):
        """main() returns exit code 1 when any finding is FAIL."""
        from unittest.mock import patch
        with patch("linsba.cli.run_audit") as mock_audit:
            mock_audit.return_value = run_audit(**compliant_host(),
                audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
                audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
                prohibited_services=[],
                passwd_content=self.passwd_content,
                shadow_content=self.shadow_content,
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                exit_code = main(["audit"])
            self.assertEqual(exit_code, 1)
            output = buf.getvalue()
            self.assertIn("AUTH-003", output)


if __name__ == "__main__":
    unittest.main()
