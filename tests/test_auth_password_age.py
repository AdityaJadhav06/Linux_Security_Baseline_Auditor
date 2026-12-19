"""Integration and orchestration tests for AUTH-002: Password aging."""

import json
import os
import unittest

from linsba.checks import check_auth_password_age
from linsba.models import FindingStatus


class TestAuthPasswordAge(unittest.TestCase):
    """Test suite for check_auth_password_age control orchestration."""

    def setUp(self):
        self.passwd_content = (
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
            "bob:x:1001:1001:Bob:/home/bob:/bin/bash\n"
        )

    def test_auth_password_age_all_compliant_pass(self):
        """Applicable accounts (alice, bob) satisfy min >= 1 and max <= 90."""
        shadow_content = (
            "root:$6$...:19000:0:99999:7:::\n"
            "alice:$6$...:19000:1:90:7:::\n"
            "bob:$6$...:19000:2:60:7:::\n"
        )
        findings = check_auth_password_age(
            passwd_content=self.passwd_content,
            shadow_content=shadow_content,
        )
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.status == FindingStatus.PASS for f in findings))
        self.assertEqual([f.control_id for f in findings], ["AUTH-002", "AUTH-002"])

    def test_auth_password_age_fail_max_age(self):
        """Account exceeding maximum age produces FAIL."""
        shadow_content = (
            "alice:$6$...:19000:1:180:7:::\n"
            "bob:$6$...:19000:1:90:7:::\n"
        )
        findings = check_auth_password_age(
            passwd_content=self.passwd_content,
            shadow_content=shadow_content,
        )
        self.assertEqual(len(findings), 2)
        alice_finding = next(f for f in findings if "alice" in f.observed)
        bob_finding = next(f for f in findings if "bob" in f.observed)

        self.assertEqual(alice_finding.status, FindingStatus.FAIL)
        self.assertIn("exceeds required 90 day(s)", alice_finding.observed)
        self.assertEqual(bob_finding.status, FindingStatus.PASS)

    def test_auth_password_age_fail_min_age(self):
        """Account with min age 0 produces FAIL."""
        shadow_content = (
            "alice:$6$...:19000:0:90:7:::\n"
            "bob:$6$...:19000:1:90:7:::\n"
        )
        findings = check_auth_password_age(
            passwd_content=self.passwd_content,
            shadow_content=shadow_content,
        )
        alice_finding = next(f for f in findings if "alice" in f.observed)
        self.assertEqual(alice_finding.status, FindingStatus.FAIL)
        self.assertIn("below required 1 day(s)", alice_finding.observed)

    def test_auth_password_age_fail_unlimited_max(self):
        """Account with UNLIMITED (99999 or empty) produces FAIL."""
        shadow_content = (
            "alice:$6$...:19000:1:99999:7:::\n"
            "bob:$6$...:19000:1::7:::\n"
        )
        findings = check_auth_password_age(
            passwd_content=self.passwd_content,
            shadow_content=shadow_content,
        )
        for f in findings:
            self.assertEqual(f.status, FindingStatus.FAIL)
            self.assertIn("UNLIMITED", f.observed)

    def test_auth_password_age_missing_shadow_entry_unknown(self):
        """Applicable account in passwd missing from shadow produces UNKNOWN."""
        shadow_content = (
            "root:$6$...:19000:0:99999:7:::\n"
            "alice:$6$...:19000:1:90:7:::\n"
            # bob is missing from shadow
        )
        findings = check_auth_password_age(
            passwd_content=self.passwd_content,
            shadow_content=shadow_content,
        )
        bob_finding = next(f for f in findings if "bob" in f.observed)
        self.assertEqual(bob_finding.status, FindingStatus.UNKNOWN)
        self.assertIn("unavailable in /etc/shadow", bob_finding.observed)

    def test_auth_password_age_excludes_root_and_system_accounts(self):
        """Root (UID 0) and system accounts (UID < 1000) are excluded from AUTH-002."""
        shadow_content = (
            "root:$6$...:19000:0:99999:7:::\n"
            "daemon:*:19000:0:99999:7:::\n"
            "alice:$6$...:19000:1:90:7:::\n"
            "bob:$6$...:19000:1:90:7:::\n"
        )
        findings = check_auth_password_age(
            passwd_content=self.passwd_content,
            shadow_content=shadow_content,
        )
        evaluated_names = [f.details.get("username") for f in findings]
        self.assertNotIn("root", evaluated_names)
        self.assertNotIn("daemon", evaluated_names)
        self.assertEqual(set(evaluated_names), {"alice", "bob"})

    def test_auth_password_age_zero_applicable_accounts_unknown(self):
        """If system contains no accounts matching UID_MIN, report UNKNOWN."""
        system_only_passwd = (
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        )
        shadow_content = (
            "root:$6$...:19000:0:99999:7:::\n"
            "daemon:*:19000:0:99999:7:::\n"
        )
        findings = check_auth_password_age(
            passwd_content=system_only_passwd,
            shadow_content=shadow_content,
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.UNKNOWN)
        self.assertIn("No applicable accounts were available for evaluation", findings[0].observed)

    def test_auth_password_age_missing_shadow_file_unknown(self):
        """Missing shadow file produces single UNKNOWN finding."""
        findings = check_auth_password_age(
            passwd_content=self.passwd_content,
            shadow_path="non_existent_shadow_file.txt",
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.UNKNOWN)
        self.assertIn("could not be evaluated due to source errors", findings[0].observed)

    def test_auth_password_age_malformed_shadow_file_unknown(self):
        """Malformed shadow file produces single UNKNOWN finding."""
        malformed_shadow = "alice:invalid_shadow_line\n"
        findings = check_auth_password_age(
            passwd_content=self.passwd_content,
            shadow_content=malformed_shadow,
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.UNKNOWN)

    def test_auth_password_age_empty_shadow_file_unknown(self):
        """Empty shadow file produces explicit UNKNOWN distinguishing from read error."""
        findings = check_auth_password_age(
            passwd_content=self.passwd_content,
            shadow_content="",
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.UNKNOWN)
        self.assertEqual(findings[0].observed, "Shadow source contains zero account records.")
        self.assertIn("Inconclusive evidence: Shadow source contains zero account records.", findings[0].evidence)

    def test_sensitive_hash_never_exposed_in_finding_or_json(self):
        """Password hashes in /etc/shadow must never leak into findings or JSON."""
        secret_hash = "$6$rounds=656000$super_secret_salt$hashed_content_12345"
        shadow_content = f"alice:{secret_hash}:19000:1:90:7:::\n"
        findings = check_auth_password_age(
            passwd_content="alice:x:1000:1000:Alice:/home/alice:/bin/bash\n",
            shadow_content=shadow_content,
        )
        self.assertEqual(len(findings), 1)
        f = findings[0]

        # Verify finding attributes
        self.assertNotIn(secret_hash, f.observed)
        self.assertNotIn(secret_hash, f.evidence)
        self.assertNotIn(secret_hash, str(f.details))

        # Verify JSON serialization
        serialized = json.dumps(f.to_dict())
        self.assertNotIn(secret_hash, serialized)

    def test_custom_uid_min(self):
        """Custom UID_MIN scope correctly includes/excludes accounts."""
        passwd_content = (
            "service_user:x:500:500:Service:/home/svc:/bin/bash\n"
            "system_user:x:499:499:System:/home/sys:/bin/bash\n"
        )
        shadow_content = (
            "service_user:$6$...:19000:1:90:7:::\n"
            "system_user:$6$...:19000:1:90:7:::\n"
        )
        findings = check_auth_password_age(
            passwd_content=passwd_content,
            shadow_content=shadow_content,
            uid_min=500,
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].details.get("username"), "service_user")

    def test_fixtures_on_disk_auth_password_age(self):
        """Verify on-disk fixtures integration for AUTH-002."""
        fixtures_dir = os.path.join(os.path.dirname(__file__), "fixtures")
        passwd_valid = os.path.join(fixtures_dir, "passwd_valid.txt")
        shadow_valid = os.path.join(fixtures_dir, "shadow_valid.txt")
        shadow_violation = os.path.join(fixtures_dir, "shadow_aging_violation.txt")

        # Valid fixtures: alice (1000) and bob (1001) both pass
        pass_findings = check_auth_password_age(
            passwd_path=passwd_valid,
            shadow_path=shadow_valid,
        )
        self.assertEqual(len(pass_findings), 2)
        self.assertTrue(all(f.status == FindingStatus.PASS for f in pass_findings))

        # Violation fixtures: alice passes, bob fails
        violation_findings = check_auth_password_age(
            passwd_path=passwd_valid,
            shadow_path=shadow_violation,
        )
        self.assertEqual(len(violation_findings), 2)
        statuses = {f.details["username"]: f.status for f in violation_findings}
        self.assertEqual(statuses["alice"], FindingStatus.PASS)
        self.assertEqual(statuses["bob"], FindingStatus.FAIL)


if __name__ == "__main__":
    unittest.main()
