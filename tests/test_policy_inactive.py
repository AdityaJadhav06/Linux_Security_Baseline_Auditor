"""Unit tests for account inactivity policy evaluation (AUTH-003)."""

import unittest

from linsba.models import FindingStatus
from linsba.observations import (
    CorrelatedAccount,
    CorrelationResult,
    PasswordAgingEntry,
)
from linsba.policies import (
    evaluate_account_inactive_policy,
    evaluate_inactive_account_policy,
)


class TestInactiveAccountPolicy(unittest.TestCase):
    """Test suite for evaluate_inactive_account_policy and boundaries."""

    def test_inactivity_0_days_pass(self):
        """Case 1: Inactivity period of 0 days -> PASS."""
        account = CorrelatedAccount(
            username="alice",
            uid=1000,
            aging=PasswordAgingEntry("alice", minimum_age_days=1, maximum_age=90, inactive_days=0),
        )
        finding = evaluate_account_inactive_policy(account, max_inactive_days=30)
        self.assertEqual(finding.status, FindingStatus.PASS)
        self.assertEqual(finding.control_id, "AUTH-003")
        self.assertEqual(finding.expected, "Inactive period <= 30 days")
        self.assertIn("Inactive period = 0 days", finding.observed)

    def test_inactivity_1_day_pass(self):
        """Case 2: Inactivity period of 1 day -> PASS."""
        account = CorrelatedAccount(
            username="bob",
            uid=1001,
            aging=PasswordAgingEntry("bob", minimum_age_days=1, maximum_age=90, inactive_days=1),
        )
        finding = evaluate_account_inactive_policy(account, max_inactive_days=30)
        self.assertEqual(finding.status, FindingStatus.PASS)
        self.assertEqual(finding.control_id, "AUTH-003")
        self.assertIn("Inactive period = 1 day", finding.observed)

    def test_inactivity_30_days_pass(self):
        """Case 3: Inactivity period of 30 days (exact boundary) -> PASS."""
        account = CorrelatedAccount(
            username="charlie",
            uid=1002,
            aging=PasswordAgingEntry("charlie", minimum_age_days=1, maximum_age=90, inactive_days=30),
        )
        finding = evaluate_account_inactive_policy(account, max_inactive_days=30)
        self.assertEqual(finding.status, FindingStatus.PASS)
        self.assertEqual(finding.control_id, "AUTH-003")
        self.assertIn("Inactive period = 30 days", finding.observed)

    def test_inactivity_31_days_fail(self):
        """Case 4: Inactivity period of 31 days (> 30 boundary violation) -> FAIL."""
        account = CorrelatedAccount(
            username="david",
            uid=1003,
            aging=PasswordAgingEntry("david", minimum_age_days=1, maximum_age=90, inactive_days=31),
        )
        finding = evaluate_account_inactive_policy(account, max_inactive_days=30)
        self.assertEqual(finding.status, FindingStatus.FAIL)
        self.assertEqual(finding.control_id, "AUTH-003")
        self.assertIn("31 days", finding.observed)
        self.assertIsNotNone(finding.remediation)

    def test_inactivity_90_days_fail(self):
        """Case 5: Inactivity period of 90 days (substantially exceeding boundary) -> FAIL."""
        account = CorrelatedAccount(
            username="eve",
            uid=1004,
            aging=PasswordAgingEntry("eve", minimum_age_days=1, maximum_age=90, inactive_days=90),
        )
        finding = evaluate_account_inactive_policy(account, max_inactive_days=30)
        self.assertEqual(finding.status, FindingStatus.FAIL)
        self.assertEqual(finding.control_id, "AUTH-003")
        self.assertIn("90 days", finding.observed)
        self.assertIsNotNone(finding.remediation)

    def test_inactivity_none_unconfigured_fail(self):
        """Case 6: Inactivity period unset or disabled (None) -> FAIL."""
        account = CorrelatedAccount(
            username="frank",
            uid=1005,
            aging=PasswordAgingEntry("frank", minimum_age_days=1, maximum_age=90, inactive_days=None),
        )
        finding = evaluate_account_inactive_policy(account, max_inactive_days=30)
        self.assertEqual(finding.status, FindingStatus.FAIL)
        self.assertEqual(finding.control_id, "AUTH-003")
        self.assertIn("No inactivity period configured", finding.observed)
        self.assertIsNotNone(finding.remediation)

    def test_missing_shadow_entry_unknown(self):
        """Case 7: Account missing from shadow database -> UNKNOWN."""
        account = CorrelatedAccount(username="grace", uid=1006, aging=None)
        finding = evaluate_account_inactive_policy(account, max_inactive_days=30)
        self.assertEqual(finding.status, FindingStatus.UNKNOWN)
        self.assertEqual(finding.control_id, "AUTH-003")
        self.assertIn("Unable to determine inactivity period", finding.observed)

    def test_correlation_error_unknown(self):
        """Case 8: Source/correlation errors -> UNKNOWN."""
        correlation = CorrelationResult(error="Passwd observation error: Malformed entry at line 3.")
        findings = evaluate_inactive_account_policy(correlation, max_inactive_days=30)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.UNKNOWN)
        self.assertEqual(findings[0].control_id, "AUTH-003")
        self.assertIn("could not be evaluated due to source errors", findings[0].observed)

    def test_empty_source_message_unknown(self):
        """Case 9: Empty source file -> UNKNOWN."""
        correlation = CorrelationResult(empty_source_message="Shadow source contains zero account records.")
        findings = evaluate_inactive_account_policy(correlation, max_inactive_days=30)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.UNKNOWN)
        self.assertEqual(findings[0].control_id, "AUTH-003")
        self.assertEqual(findings[0].observed, "Shadow source contains zero account records.")

    def test_no_applicable_accounts_unknown(self):
        """Case 10: Zero applicable accounts in scope -> UNKNOWN."""
        correlation = CorrelationResult(applicable_accounts=[])
        findings = evaluate_inactive_account_policy(correlation, max_inactive_days=30)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.UNKNOWN)
        self.assertEqual(findings[0].control_id, "AUTH-003")
        self.assertIn("No applicable accounts", findings[0].observed)

    def test_multiple_accounts_independent_findings(self):
        """Case 11: Multiple accounts evaluate to independent findings."""
        acc1 = CorrelatedAccount("alice", 1000, PasswordAgingEntry("alice", 1, 90, inactive_days=15))
        acc2 = CorrelatedAccount("bob", 1001, PasswordAgingEntry("bob", 1, 90, inactive_days=45))
        acc3 = CorrelatedAccount("charlie", 1002, PasswordAgingEntry("charlie", 1, 90, inactive_days=None))
        acc4 = CorrelatedAccount("david", 1003, None)

        correlation = CorrelationResult(applicable_accounts=[acc1, acc2, acc3, acc4])
        findings = evaluate_inactive_account_policy(correlation, max_inactive_days=30)

        self.assertEqual(len(findings), 4)
        self.assertEqual(findings[0].status, FindingStatus.PASS)
        self.assertEqual(findings[0].details["username"], "alice")
        self.assertEqual(findings[1].status, FindingStatus.FAIL)
        self.assertEqual(findings[1].details["username"], "bob")
        self.assertEqual(findings[2].status, FindingStatus.FAIL)
        self.assertEqual(findings[2].details["username"], "charlie")
        self.assertEqual(findings[3].status, FindingStatus.UNKNOWN)
        self.assertEqual(findings[3].details["username"], "david")

    def test_finding_contract_fields_and_no_sensitive_data(self):
        """Case 12: Verify control_id=AUTH-003, expected policy, observed text, and no sensitive leakage."""
        account = CorrelatedAccount(
            username="alice",
            uid=1000,
            aging=PasswordAgingEntry("alice", minimum_age_days=1, maximum_age=90, inactive_days=30),
        )
        finding = evaluate_account_inactive_policy(account, max_inactive_days=30)
        self.assertEqual(finding.control_id, "AUTH-003")
        self.assertEqual(finding.title, "Account inactivity period")
        self.assertEqual(finding.expected, "Inactive period <= 30 days")
        self.assertIn("Inactive period = 30 days", finding.observed)

        # Verify no sensitive data or arbitrary memory leaked
        finding_dict = finding.to_dict()
        for key, val in finding_dict.items():
            str_val = str(val)
            self.assertNotIn("password", str_val.lower())
            self.assertNotIn("$6$", str_val)
            self.assertNotIn("$y$", str_val)


if __name__ == "__main__":
    unittest.main()
