"""Unit tests for account correlation between passwd and shadow (AUTH-002 prerequisite)."""

import unittest

from linsba.observations import (
    PasswordAgingEntry,
    PasswdEntry,
    PasswdObservation,
    ShadowObservation,
    correlate_accounts,
)


class TestAccountCorrelation(unittest.TestCase):
    """Test suite for correlate_accounts."""

    def setUp(self):
        self.valid_passwd_entries = [
            PasswdEntry(username="root", uid=0),
            PasswdEntry(username="daemon", uid=1),
            PasswdEntry(username="sysadmin", uid=999),
            PasswdEntry(username="alice", uid=1000),
            PasswdEntry(username="bob", uid=1001),
        ]
        self.passwd_obs = PasswdObservation(
            source="/etc/passwd",
            entries=self.valid_passwd_entries,
            all_users=["root", "daemon", "sysadmin", "alice", "bob"],
            user_uids={"root": 0, "daemon": 1, "sysadmin": 999, "alice": 1000, "bob": 1001},
            raw_entry_count=5,
        )
        self.shadow_entries = {
            "root": PasswordAgingEntry(username="root", minimum_age_days=0, maximum_age=99999),
            "alice": PasswordAgingEntry(username="alice", minimum_age_days=1, maximum_age=90, inactive_days=30),
            "ghost": PasswordAgingEntry(username="ghost", minimum_age_days=1, maximum_age=90),
        }
        self.shadow_obs = ShadowObservation(
            source="/etc/shadow",
            entries=self.shadow_entries,
            raw_entry_count=3,
        )

    def test_uid_below_uid_min_excluded(self):
        """Case 11: UID below UID_MIN (999 < 1000) is excluded."""
        result = correlate_accounts(self.passwd_obs, self.shadow_obs, uid_min=1000)
        applicable_names = [a.username for a in result.applicable_accounts]
        self.assertNotIn("sysadmin", applicable_names)
        self.assertIn("sysadmin", result.excluded_accounts)

    def test_uid_exactly_uid_min_included(self):
        """Case 12: UID exactly UID_MIN (1000 == 1000) is included."""
        result = correlate_accounts(self.passwd_obs, self.shadow_obs, uid_min=1000)
        applicable_names = [a.username for a in result.applicable_accounts]
        self.assertIn("alice", applicable_names)

    def test_uid_above_uid_min_included(self):
        """Case 13: UID above UID_MIN (1001 > 1000) is included."""
        result = correlate_accounts(self.passwd_obs, self.shadow_obs, uid_min=1000)
        applicable_names = [a.username for a in result.applicable_accounts]
        self.assertIn("bob", applicable_names)

    def test_root_uid_zero_excluded(self):
        """Case 14: Root UID 0 is excluded from normal user password aging scope."""
        result = correlate_accounts(self.passwd_obs, self.shadow_obs, uid_min=1000)
        applicable_names = [a.username for a in result.applicable_accounts]
        self.assertNotIn("root", applicable_names)
        self.assertIn("root", result.excluded_accounts)

    def test_matching_passwd_and_shadow_correlated(self):
        """Case 20: Matching account correlates with its shadow aging metadata."""
        result = correlate_accounts(self.passwd_obs, self.shadow_obs, uid_min=1000)
        alice_corr = next(a for a in result.applicable_accounts if a.username == "alice")
        self.assertIsNotNone(alice_corr.aging)
        self.assertEqual(alice_corr.aging.minimum_age_days, 1)
        self.assertEqual(alice_corr.aging.maximum_age, 90)
        self.assertEqual(alice_corr.aging.inactive_days, 30)

    def test_applicable_passwd_account_missing_from_shadow(self):
        """Case 21: Applicable account in passwd missing from shadow has aging=None."""
        result = correlate_accounts(self.passwd_obs, self.shadow_obs, uid_min=1000)
        bob_corr = next(a for a in result.applicable_accounts if a.username == "bob")
        self.assertIsNone(bob_corr.aging)

    def test_shadow_only_account_ignored(self):
        """Case 22: Account present in shadow but not in passwd is not evaluated."""
        result = correlate_accounts(self.passwd_obs, self.shadow_obs, uid_min=1000)
        applicable_names = [a.username for a in result.applicable_accounts]
        self.assertNotIn("ghost", applicable_names)

    def test_correlation_propagates_passwd_error(self):
        """Passwd observation error propagates cleanly."""
        bad_passwd = PasswdObservation(source="/etc/passwd", error="File unreadable")
        result = correlate_accounts(bad_passwd, self.shadow_obs)
        self.assertIsNotNone(result.error)
        self.assertIn("Passwd observation error", result.error)

    def test_correlation_propagates_shadow_error(self):
        """Shadow observation error propagates cleanly."""
        bad_shadow = ShadowObservation(source="/etc/shadow", error="Permission denied")
        result = correlate_accounts(self.passwd_obs, bad_shadow)
        self.assertIsNotNone(result.error)
        self.assertIn("Shadow observation error", result.error)

    def test_empty_passwd_source_sets_empty_source_message(self):
        """Empty passwd source is explicitly distinguished from error."""
        empty_passwd = PasswdObservation(source="/etc/passwd", raw_entry_count=0)
        result = correlate_accounts(empty_passwd, self.shadow_obs)
        self.assertIsNone(result.error)
        self.assertIsNotNone(result.empty_source_message)
        self.assertIn("zero account records", result.empty_source_message)

    def test_empty_shadow_source_sets_empty_source_message(self):
        """Empty shadow source is explicitly distinguished from error."""
        empty_shadow = ShadowObservation(source="/etc/shadow", raw_entry_count=0)
        result = correlate_accounts(self.passwd_obs, empty_shadow)
        self.assertIsNone(result.error)
        self.assertIsNotNone(result.empty_source_message)
        self.assertIn("zero account records", result.empty_source_message)


if __name__ == "__main__":
    unittest.main()
