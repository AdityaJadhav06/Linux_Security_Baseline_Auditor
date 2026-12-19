"""Unit tests for password aging policy evaluation (AUTH-002 prerequisite)."""

import unittest

from linsba.models import FindingStatus
from linsba.observations import (
    UNLIMITED,
    CorrelatedAccount,
    CorrelationResult,
    PasswordAgingEntry,
)
from linsba.policies import (
    evaluate_account_password_age_policy,
    evaluate_password_age_policy,
)


class TestPasswordAgingPolicy(unittest.TestCase):
    """Test suite for evaluate_password_age_policy and boundaries."""

    def test_boundary_compliant_min1_max90_pass(self):
        """Case 15: Exact boundaries (min=1, max=90) -> PASS."""
        account = CorrelatedAccount(
            username="alice",
            uid=1000,
            aging=PasswordAgingEntry("alice", minimum_age_days=1, maximum_age=90),
        )
        finding = evaluate_account_password_age_policy(account)
        self.assertEqual(finding.status, FindingStatus.PASS)
        self.assertEqual(finding.control_id, "AUTH-002")
        self.assertIn("alice", finding.observed)
        self.assertIn("minimum age 1 day(s)", finding.observed)
        self.assertIn("maximum age 90 day(s)", finding.observed)

    def test_compliant_within_bounds_pass(self):
        """Compliant values (min=2, max=60) -> PASS."""
        account = CorrelatedAccount(
            username="bob",
            uid=1001,
            aging=PasswordAgingEntry("bob", minimum_age_days=2, maximum_age=60),
        )
        finding = evaluate_account_password_age_policy(account)
        self.assertEqual(finding.status, FindingStatus.PASS)

    def test_boundary_violation_max91_fail(self):
        """Case 16: Maximum age 91 (> 90) -> FAIL."""
        account = CorrelatedAccount(
            username="charlie",
            uid=1002,
            aging=PasswordAgingEntry("charlie", minimum_age_days=1, maximum_age=91),
        )
        finding = evaluate_account_password_age_policy(account)
        self.assertEqual(finding.status, FindingStatus.FAIL)
        self.assertIn("exceeds required 90 day(s)", finding.observed)

    def test_boundary_violation_min0_fail(self):
        """Case 17: Minimum age 0 (< 1) -> FAIL."""
        account = CorrelatedAccount(
            username="david",
            uid=1003,
            aging=PasswordAgingEntry("david", minimum_age_days=0, maximum_age=90),
        )
        finding = evaluate_account_password_age_policy(account)
        self.assertEqual(finding.status, FindingStatus.FAIL)
        self.assertIn("is below required 1 day(s)", finding.observed)

    def test_both_min0_and_max91_fail(self):
        """Case 18: Both minimum age 0 and maximum age 91 -> FAIL."""
        account = CorrelatedAccount(
            username="eve",
            uid=1004,
            aging=PasswordAgingEntry("eve", minimum_age_days=0, maximum_age=91),
        )
        finding = evaluate_account_password_age_policy(account)
        self.assertEqual(finding.status, FindingStatus.FAIL)
        self.assertIn("below required", finding.observed)
        self.assertIn("exceeds required", finding.observed)

    def test_unlimited_maximum_fail(self):
        """Case 19: UNLIMITED maximum age -> FAIL."""
        account = CorrelatedAccount(
            username="frank",
            uid=1005,
            aging=PasswordAgingEntry("frank", minimum_age_days=1, maximum_age=UNLIMITED),
        )
        finding = evaluate_account_password_age_policy(account)
        self.assertEqual(finding.status, FindingStatus.FAIL)
        self.assertIn("UNLIMITED", finding.observed)
        self.assertIn("UNLIMITED", finding.evidence)

    def test_missing_shadow_entry_unknown(self):
        """Missing shadow entry yields UNKNOWN."""
        account = CorrelatedAccount(username="grace", uid=1006, aging=None)
        finding = evaluate_account_password_age_policy(account)
        self.assertEqual(finding.status, FindingStatus.UNKNOWN)
        self.assertIn("unavailable in /etc/shadow", finding.observed)

    def test_evaluate_policy_no_applicable_accounts_unknown(self):
        """Empty applicable accounts yields single UNKNOWN finding."""
        correlation = CorrelationResult(applicable_accounts=[])
        findings = evaluate_password_age_policy(correlation)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.UNKNOWN)
        self.assertIn("No applicable accounts", findings[0].observed)

    def test_evaluate_policy_correlation_error_unknown(self):
        """Correlation error yields single UNKNOWN finding."""
        correlation = CorrelationResult(error="Shadow file unreadable")
        findings = evaluate_password_age_policy(correlation)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.UNKNOWN)
        self.assertIn("could not be evaluated due to source errors", findings[0].observed)

    def test_evaluate_policy_empty_source_message_unknown(self):
        """Empty source yields explicit UNKNOWN finding distinguishing it from read errors."""
        correlation = CorrelationResult(empty_source_message="Shadow source contains zero account records.")
        findings = evaluate_password_age_policy(correlation)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.UNKNOWN)
        self.assertEqual(findings[0].observed, "Shadow source contains zero account records.")
        self.assertIn("Inconclusive evidence: Shadow source contains zero account records.", findings[0].evidence)

    def test_evaluate_policy_multiple_accounts_independent(self):
        """Case 23: Multiple accounts evaluated independently."""
        acc1 = CorrelatedAccount("alice", 1000, PasswordAgingEntry("alice", 1, 90))
        acc2 = CorrelatedAccount("bob", 1001, PasswordAgingEntry("bob", 0, 90))
        acc3 = CorrelatedAccount("charlie", 1002, None)

        correlation = CorrelationResult(applicable_accounts=[acc1, acc2, acc3])
        findings = evaluate_password_age_policy(correlation)

        self.assertEqual(len(findings), 3)
        self.assertEqual(findings[0].status, FindingStatus.PASS)
        self.assertEqual(findings[1].status, FindingStatus.FAIL)
        self.assertEqual(findings[2].status, FindingStatus.UNKNOWN)


if __name__ == "__main__":
    unittest.main()
