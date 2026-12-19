"""Test suite for AUTH-001: UID 0 accounts control."""

import os
import unittest
from unittest.mock import mock_open, patch

from linsba.checks import check_auth_uid_zero
from linsba.cli import determine_exit_code
from linsba.models import Finding, FindingStatus
from linsba.observations import PasswdEntry


class TestAuthUidZero(unittest.TestCase):
    """Unit and edge-case tests for AUTH-001."""

    def test_pass_only_root_uid_zero(self):
        """Case 1: Standard compliant passwd where only root has UID 0."""
        content = (
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
        )
        [finding] = check_auth_uid_zero(passwd_content=content)
        self.assertEqual(finding.status, FindingStatus.PASS)
        self.assertEqual(finding.control_id, "AUTH-001")
        self.assertIn("Only root has UID 0", finding.observed)
        self.assertIn("['root']", finding.evidence)

    def test_fail_non_root_uid_zero(self):
        """Case 2: Passwd with an unauthorized non-root UID 0 account (e.g. toor)."""
        content = (
            "root:x:0:0:root:/root:/bin/bash\n"
            "toor:x:0:0:Backdoor Root:/root:/bin/bash\n"
            "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
        )
        [finding] = check_auth_uid_zero(passwd_content=content)
        self.assertEqual(finding.status, FindingStatus.FAIL)
        self.assertIn("toor", finding.observed)
        self.assertIn("toor", finding.evidence)

    def test_fail_missing_root_account(self):
        """Case 3: Passwd missing the root account entirely."""
        content = (
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
        )
        [finding] = check_auth_uid_zero(passwd_content=content)
        self.assertEqual(finding.status, FindingStatus.FAIL)
        self.assertIn("root account is missing", finding.observed)

    def test_fail_root_exists_with_nonzero_uid(self):
        """Case 4: Passwd has root account, but its UID is not 0."""
        content = (
            "root:x:1000:1000:Misconfigured Root:/root:/bin/bash\n"
            "alice:x:1001:1001:Alice:/home/alice:/bin/bash\n"
        )
        [finding] = check_auth_uid_zero(passwd_content=content)
        self.assertEqual(finding.status, FindingStatus.FAIL)
        self.assertIn("does not have UID 0", finding.observed)
        self.assertIn("1000", finding.evidence)

    def test_fail_multiple_non_root_uid_zero(self):
        """Case 5: Passwd with multiple extra UID 0 accounts."""
        content = (
            "root:x:0:0:root:/root:/bin/bash\n"
            "admin:x:0:0:Admin:/root:/bin/bash\n"
            "superuser:x:0:0:Super:/root:/bin/bash\n"
        )
        [finding] = check_auth_uid_zero(passwd_content=content)
        self.assertEqual(finding.status, FindingStatus.FAIL)
        self.assertIn("admin", finding.observed)
        self.assertIn("superuser", finding.observed)

    def test_unknown_malformed_entry(self):
        """Case 6: Malformed entry (missing fields or invalid non-int UID)."""
        content = "root:x:not_an_int:0:root:/root:/bin/bash\n"
        [finding] = check_auth_uid_zero(passwd_content=content)
        self.assertEqual(finding.status, FindingStatus.UNKNOWN)
        self.assertIn("could not be reliably verified", finding.observed)

    def test_unknown_valid_root_with_trailing_malformed_entry(self):
        """Case 7: Valid root account followed by corrupt entry must produce UNKNOWN, not PASS."""
        content = (
            "root:x:0:0:root:/root:/bin/bash\n"
            "corrupted_line_without_colons\n"
        )
        [finding] = check_auth_uid_zero(passwd_content=content)
        self.assertEqual(finding.status, FindingStatus.UNKNOWN)
        self.assertIn("could not be reliably verified", finding.observed)

    def test_unknown_empty_content(self):
        """Case 8: Empty passwd file or database."""
        content = ""
        [finding] = check_auth_uid_zero(passwd_content=content)
        self.assertEqual(finding.status, FindingStatus.UNKNOWN)
        self.assertIn("empty", finding.observed)

    def test_unknown_missing_file_oserror(self):
        """Case 9: Target file does not exist on disk."""
        non_existent = "non_existent_file_path_12345.txt"
        [finding] = check_auth_uid_zero(passwd_path=non_existent)
        self.assertEqual(finding.status, FindingStatus.UNKNOWN)
        self.assertIn("could not be reliably verified", finding.observed)

    def test_unknown_mocked_oserror(self):
        """Case 10: Mocked OSError (permission denied / read failure) without OS dependence."""
        with patch("builtins.open", side_effect=OSError("Permission denied")):
            [finding] = check_auth_uid_zero(passwd_path="/etc/passwd")
            self.assertEqual(finding.status, FindingStatus.UNKNOWN)
            self.assertIn("Cannot read passwd source", finding.evidence)

    def test_cli_exit_code_determination(self):
        """Case 11: CLI exit code calculation (0=PASS/WARN, 1=FAIL, 2=UNKNOWN/ERROR)."""
        pass_finding = Finding("C1", "T", FindingStatus.PASS, "E", "O", "Ev")
        warn_finding = Finding("C2", "T", FindingStatus.WARN, "E", "O", "Ev")
        fail_finding = Finding("C3", "T", FindingStatus.FAIL, "E", "O", "Ev")
        unknown_finding = Finding("C4", "T", FindingStatus.UNKNOWN, "E", "O", "Ev")
        error_finding = Finding("C5", "T", FindingStatus.ERROR, "E", "O", "Ev")

        # All PASS -> 0
        self.assertEqual(determine_exit_code([pass_finding]), 0)
        # PASS + WARN -> 0
        self.assertEqual(determine_exit_code([pass_finding, warn_finding]), 0)
        # Any FAIL -> 1
        self.assertEqual(determine_exit_code([pass_finding, fail_finding]), 1)
        self.assertEqual(determine_exit_code([unknown_finding, fail_finding]), 1)
        # UNKNOWN or ERROR without FAIL -> 2
        self.assertEqual(determine_exit_code([pass_finding, unknown_finding]), 2)
        self.assertEqual(determine_exit_code([pass_finding, error_finding]), 2)

    def test_fixtures_on_disk(self):
        """Case 12: Verify execution against actual fixture files on disk."""
        fixtures_dir = os.path.join(os.path.dirname(__file__), "fixtures")
        valid_path = os.path.join(fixtures_dir, "passwd_valid.txt")
        nonroot_path = os.path.join(fixtures_dir, "passwd_nonroot_uid0.txt")
        missing_root_path = os.path.join(fixtures_dir, "passwd_missing_root.txt")
        malformed_path = os.path.join(fixtures_dir, "passwd_malformed.txt")

        self.assertEqual(check_auth_uid_zero(passwd_path=valid_path)[0].status, FindingStatus.PASS)
        self.assertEqual(check_auth_uid_zero(passwd_path=nonroot_path)[0].status, FindingStatus.FAIL)
        self.assertEqual(check_auth_uid_zero(passwd_path=missing_root_path)[0].status, FindingStatus.FAIL)
        self.assertEqual(check_auth_uid_zero(passwd_path=malformed_path)[0].status, FindingStatus.UNKNOWN)

    def test_unknown_duplicate_root_entry(self):
        """Case 13: Duplicate root entry must result in UNKNOWN, not PASS."""
        content = (
            "root:x:0:0:root:/root:/bin/bash\n"
            "root:x:0:0:duplicate:/root:/bin/bash\n"
        )
        [finding] = check_auth_uid_zero(passwd_content=content)
        self.assertEqual(finding.status, FindingStatus.UNKNOWN)
        self.assertIn("could not be reliably verified", finding.observed)
        self.assertIn("Duplicate username", finding.evidence)

    def test_unknown_duplicate_nonroot_entry(self):
        """Case 14: Duplicate regular user entry must result in UNKNOWN."""
        content = (
            "root:x:0:0:root:/root:/bin/bash\n"
            "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
            "alice:x:1001:1001:Alice Duplicate:/home/alice:/bin/bash\n"
        )
        [finding] = check_auth_uid_zero(passwd_content=content)
        self.assertEqual(finding.status, FindingStatus.UNKNOWN)
        self.assertIn("could not be reliably verified", finding.observed)
        self.assertIn("Duplicate username", finding.evidence)

    def test_sensitive_data_not_exposed_in_malformed_evidence(self):
        """Case 15: Secret/credential data in malformed entries must never be echoed in findings."""
        secret_hash = "$6$rounds=656000$saltsalt$hashedpasswordstring123456"
        content = (
            "root:x:0:0:root:/root:/bin/bash\n"
            f"corrupt:line:with:secret:{secret_hash}\n"
        )
        [finding] = check_auth_uid_zero(passwd_content=content)
        self.assertEqual(finding.status, FindingStatus.UNKNOWN)
        self.assertNotIn(secret_hash, finding.evidence)
        self.assertNotIn(secret_hash, finding.observed)
        self.assertNotIn(secret_hash, str(finding.details))
        # Ensure it reports clean line metadata instead
        self.assertIn("line 2", finding.evidence)

    def test_passwd_entry_model_excludes_sensitive_attributes(self):
        """Case 16: PasswdEntry observation model must not carry password or unneeded credential fields."""
        entry = PasswdEntry(username="root", uid=0)
        self.assertEqual(entry.username, "root")
        self.assertEqual(entry.uid, 0)
        self.assertFalse(hasattr(entry, "password"))
        self.assertFalse(hasattr(entry, "gid"))
        self.assertFalse(hasattr(entry, "gecos"))
        self.assertFalse(hasattr(entry, "home"))
        self.assertFalse(hasattr(entry, "shell"))

    def test_check_auth_uid_zero_returns_list_of_findings(self):
        """Case 17: Standardized control interface returns List[Finding]."""
        findings = check_auth_uid_zero(passwd_content="root:x:0:0:root:/root:/bin/bash\n")
        self.assertIsInstance(findings, list)
        self.assertEqual(len(findings), 1)
        self.assertIsInstance(findings[0], Finding)
        self.assertEqual(findings[0].status, FindingStatus.PASS)


if __name__ == "__main__":
    unittest.main()
