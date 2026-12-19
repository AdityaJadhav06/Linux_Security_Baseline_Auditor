"""Unit tests for shadow observation parsing (AUTH-002 prerequisite)."""

import unittest
from unittest.mock import patch

from linsba.models import PasswordStatus
from linsba.observations import (
    UNLIMITED,
    PasswordAgingEntry,
    ShadowObservation,
    observe_shadow,
)


class TestShadowObservation(unittest.TestCase):
    """Test suite for observe_shadow and PasswordAgingEntry."""

    def test_valid_shadow_entry_parses_correctly(self):
        """Case 1: Standard valid shadow entry parses username, min, and max."""
        content = "alice:$6$saltsalt$hashedpassword:19000:1:90:7:::\n"
        obs = observe_shadow(shadow_content=content)
        self.assertFalse(obs.is_malformed)
        self.assertIsNone(obs.error)
        self.assertEqual(obs.raw_entry_count, 1)
        self.assertIn("alice", obs.entries)

        entry = obs.entries["alice"]
        self.assertEqual(entry.username, "alice")
        self.assertEqual(entry.minimum_age_days, 1)
        self.assertEqual(entry.maximum_age, 90)

    def test_minimum_age_parses_correctly(self):
        """Case 2: Custom minimum age and empty field default to 0."""
        content = (
            "alice:$6$...:19000:7:90:7:::\n"
            "bob:$6$...:19000::90:7:::\n"
        )
        obs = observe_shadow(shadow_content=content)
        self.assertEqual(obs.entries["alice"].minimum_age_days, 7)
        self.assertEqual(obs.entries["bob"].minimum_age_days, 0)

    def test_maximum_age_parses_finite_number(self):
        """Case 3: Standard finite maximum password age."""
        content = "charlie:$6$...:19000:1:60:7:::\n"
        obs = observe_shadow(shadow_content=content)
        self.assertEqual(obs.entries["charlie"].maximum_age, 60)

    def test_password_hash_is_not_retained(self):
        """Case 4: Password hash is strictly discarded and never stored in PasswordAgingEntry."""
        secret_hash = "$6$rounds=656000$saltsalt$hashedpassword12345"
        content = f"alice:{secret_hash}:19000:1:90:7:::\n"
        obs = observe_shadow(shadow_content=content)
        entry = obs.entries["alice"]

        self.assertFalse(hasattr(entry, "password"))
        self.assertFalse(hasattr(entry, "hash"))
        self.assertFalse(hasattr(entry, "raw_line"))

    def test_malformed_field_count_is_unknown(self):
        """Case 5: Line with fewer or more than 9 fields triggers is_malformed."""
        content = "alice:$6$...:19000:1:90:7:\n"  # only 7 fields
        obs = observe_shadow(shadow_content=content)
        self.assertTrue(obs.is_malformed)
        self.assertIn("expected 9 colon-separated fields", obs.error)

    def test_non_integer_min_age_is_unknown(self):
        """Case 6: Non-integer minimum age triggers is_malformed."""
        content = "alice:$6$...:19000:not_an_int:90:7:::\n"
        obs = observe_shadow(shadow_content=content)
        self.assertTrue(obs.is_malformed)
        self.assertIn("non-integer minimum age", obs.error)

    def test_non_integer_max_age_is_unknown(self):
        """Case 7: Non-integer maximum age triggers is_malformed."""
        content = "alice:$6$...:19000:1:invalid_max:7:::\n"
        obs = observe_shadow(shadow_content=content)
        self.assertTrue(obs.is_malformed)
        self.assertIn("non-integer maximum age", obs.error)

    def test_empty_shadow_source(self):
        """Case 8: Empty shadow file returns empty entries and 0 count."""
        obs = observe_shadow(shadow_content="")
        self.assertFalse(obs.is_malformed)
        self.assertEqual(obs.raw_entry_count, 0)
        self.assertEqual(len(obs.entries), 0)

    def test_missing_shadow_source(self):
        """Case 9: Missing shadow file safely returns error."""
        obs = observe_shadow(shadow_path="non_existent_shadow_file.txt")
        self.assertIsNotNone(obs.error)
        self.assertIn("Cannot read shadow source", obs.error)

    def test_oserror_reading_shadow_source(self):
        """Case 10: Mocked OSError safely recorded in observation without crashing."""
        with patch("builtins.open", side_effect=OSError("Permission denied")):
            obs = observe_shadow(shadow_path="/etc/shadow")
            self.assertIsNotNone(obs.error)
            self.assertIn("Cannot read shadow source", obs.error)

    def test_unlimited_maximum_represented_semantically(self):
        """Case 11: 99999 and empty max age are represented as UNLIMITED."""
        content = (
            "alice:$6$...:19000:1:99999:7:::\n"
            "bob:$6$...:19000:1::7:::\n"
            "charlie:$6$...:19000:1:100000:7:::\n"
        )
        obs = observe_shadow(shadow_content=content)
        self.assertEqual(obs.entries["alice"].maximum_age, UNLIMITED)
        self.assertEqual(obs.entries["bob"].maximum_age, UNLIMITED)
        self.assertEqual(obs.entries["charlie"].maximum_age, UNLIMITED)

    def test_sensitive_hash_not_echoed_in_malformed_error(self):
        """Case 12: Secret hashes on malformed lines are never echoed in error message."""
        secret_hash = "$6$rounds=656000$super_secret_hash_value"
        content = f"alice:{secret_hash}:broken_line\n"
        obs = observe_shadow(shadow_content=content)
        self.assertTrue(obs.is_malformed)
        self.assertNotIn(secret_hash, obs.error)
        self.assertIn("line 1", obs.error)

    def test_duplicate_username_in_shadow(self):
        """Case 13: Duplicate username in shadow marks observation as malformed."""
        content = (
            "alice:$6$...:19000:1:90:7:::\n"
            "alice:$6$...:19000:1:60:7:::\n"
        )
        obs = observe_shadow(shadow_content=content)
        self.assertTrue(obs.is_malformed)
        self.assertIn("Duplicate username in shadow", obs.error)

    def test_valid_inactivity_period_parses_correctly(self):
        """Case 14: Valid inactivity period (0 and positive integer) parses to int."""
        content = (
            "alice:$6$...:19000:1:90:7:30::\n"
            "bob:$6$...:19000:1:90:7:0::\n"
        )
        obs = observe_shadow(shadow_content=content)
        self.assertFalse(obs.is_malformed)
        self.assertEqual(obs.entries["alice"].inactive_days, 30)
        self.assertEqual(obs.entries["bob"].inactive_days, 0)

    def test_unset_or_negative_one_inactivity_parses_as_none(self):
        """Case 15: Empty inactivity field or -1 maps to None (not configured / disabled)."""
        content = (
            "alice:$6$...:19000:1:90:7:::\n"
            "bob:$6$...:19000:1:90:7:-1::\n"
        )
        obs = observe_shadow(shadow_content=content)
        self.assertFalse(obs.is_malformed)
        self.assertIsNone(obs.entries["alice"].inactive_days)
        self.assertIsNone(obs.entries["bob"].inactive_days)

    def test_non_integer_inactivity_period_marks_malformed(self):
        """Case 16: Non-integer inactivity period marks observation as malformed."""
        content = "alice:$6$...:19000:1:90:7:not_an_int::\n"
        obs = observe_shadow(shadow_content=content)
        self.assertTrue(obs.is_malformed)
        self.assertIn("non-integer inactivity period", obs.error)

    def test_invalid_negative_inactivity_period_marks_malformed(self):
        """Case 17: Inactivity period less than -1 (e.g. -2) marks observation as malformed."""
        content = "alice:$6$...:19000:1:90:7:-2::\n"
        obs = observe_shadow(shadow_content=content)
        self.assertTrue(obs.is_malformed)
        self.assertIn("invalid negative inactivity period", obs.error)

    def test_password_status_locked_with_exclamation(self):
        """Case 18: Password field prefixed with ! or !! classifies as LOCKED."""
        content = (
            "alice:!$6$rounds=656000$salt$hash:19000:1:90:7:::\n"
            "bob:!!$6$rounds=656000$salt$hash:19000:1:90:7:::\n"
        )
        obs = observe_shadow(shadow_content=content)
        self.assertFalse(obs.is_malformed)
        self.assertEqual(obs.password_statuses["alice"], PasswordStatus.LOCKED)
        self.assertEqual(obs.password_statuses["bob"], PasswordStatus.LOCKED)

    def test_password_status_disabled_with_asterisk(self):
        """Case 19: Password field exactly '*' classifies as DISABLED."""
        content = "daemon:*:19000:0:99999:7:::\n"
        obs = observe_shadow(shadow_content=content)
        self.assertFalse(obs.is_malformed)
        self.assertEqual(obs.password_statuses["daemon"], PasswordStatus.DISABLED)

    def test_password_status_unlocked_with_hash(self):
        """Case 20: Password field with active password hash classifies as UNLOCKED."""
        content = "alice:$6$rounds=656000$salt$hash:19000:1:90:7:::\n"
        obs = observe_shadow(shadow_content=content)
        self.assertFalse(obs.is_malformed)
        self.assertEqual(obs.password_statuses["alice"], PasswordStatus.UNLOCKED)

    def test_password_status_empty_field(self):
        """Case 21: Empty password field classifies as EMPTY."""
        content = "alice::19000:1:90:7:::\n"
        obs = observe_shadow(shadow_content=content)
        self.assertFalse(obs.is_malformed)
        self.assertEqual(obs.password_statuses["alice"], PasswordStatus.EMPTY)

    def test_password_hash_strictly_excluded_from_observation_model(self):
        """Case 22: Secret hash never appears in any attribute or dictionary of ShadowObservation."""
        secret_hash = "$6$rounds=656000$secret_salt$ultra_secret_hash_value"
        content = f"alice:{secret_hash}:19000:1:90:7:::\n"
        obs = observe_shadow(shadow_content=content)

        # Neither entries nor password_statuses nor error should contain secret_hash
        self.assertEqual(obs.password_statuses["alice"], PasswordStatus.UNLOCKED)
        self.assertNotIn(secret_hash, str(obs.password_statuses))
        self.assertNotIn(secret_hash, str(obs.entries))


if __name__ == "__main__":
    unittest.main()
