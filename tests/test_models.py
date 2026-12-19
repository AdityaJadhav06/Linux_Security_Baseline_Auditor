"""Tests for domain models in linsba.models."""

import json
import unittest

from linsba.models import Finding, FindingStatus


class TestFindingModels(unittest.TestCase):
    """Test suite for Finding and FindingStatus."""

    def test_finding_status_enum_values(self):
        """Verify all defined statuses exist."""
        self.assertEqual(FindingStatus.PASS.value, "PASS")
        self.assertEqual(FindingStatus.WARN.value, "WARN")
        self.assertEqual(FindingStatus.FAIL.value, "FAIL")
        self.assertEqual(FindingStatus.UNKNOWN.value, "UNKNOWN")
        self.assertEqual(FindingStatus.ERROR.value, "ERROR")

    def test_finding_creation_and_defaults(self):
        """Verify default field factory and attribute access."""
        finding = Finding(
            control_id="TEST-001",
            title="Sample Control",
            status=FindingStatus.PASS,
            expected="Expected condition",
            observed="Observed condition",
            evidence="Evidence detail",
        )
        self.assertEqual(finding.control_id, "TEST-001")
        self.assertEqual(finding.title, "Sample Control")
        self.assertEqual(finding.status, FindingStatus.PASS)
        self.assertIsNone(finding.remediation)
        self.assertEqual(finding.details, {})

    def test_finding_to_dict_and_json_serialization(self):
        """Verify to_dict returns a JSON-serializable dictionary with correct keys."""
        finding = Finding(
            control_id="AUTH-001",
            title="UID 0 accounts",
            status=FindingStatus.PASS,
            expected="Only root has UID 0",
            observed="Only root has UID 0",
            evidence="/etc/passwd: usernames with UID 0 = ['root']",
            remediation=None,
            details={"uid_zero_users": ["root"]},
        )
        d = finding.to_dict()
        self.assertEqual(d["control_id"], "AUTH-001")
        self.assertEqual(d["status"], "PASS")
        self.assertIsNone(d["remediation"])
        self.assertEqual(d["details"], {"uid_zero_users": ["root"]})

        # Ensure valid JSON serialization
        serialized = json.dumps(d)
        deserialized = json.loads(serialized)
        self.assertEqual(deserialized["status"], "PASS")
        self.assertEqual(deserialized["control_id"], "AUTH-001")

    def test_finding_to_human_readable(self):
        """Verify formatted terminal text representation."""
        finding = Finding(
            control_id="AUTH-001",
            title="UID 0 accounts",
            status=FindingStatus.FAIL,
            expected="Only the root account has UID 0.",
            observed="Accounts other than root have UID 0: ['toor']",
            evidence="/etc/passwd: usernames with UID 0 = ['root', 'toor']",
            remediation="Remove or assign unique UID to non-root accounts.",
        )
        text = finding.to_human_readable()
        self.assertIn("[FAIL] AUTH-001 - UID 0 accounts", text)
        self.assertIn("Expected: Only the root account has UID 0.", text)
        self.assertIn("Observed: Accounts other than root have UID 0: ['toor']", text)
        self.assertIn("Evidence: /etc/passwd: usernames with UID 0 = ['root', 'toor']", text)
        self.assertIn("Remediation: Remove or assign unique UID to non-root accounts.", text)


if __name__ == "__main__":
    unittest.main()
