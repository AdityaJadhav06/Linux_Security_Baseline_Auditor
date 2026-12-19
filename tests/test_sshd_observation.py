"""Unit tests for SSH daemon configuration observation layer."""

import unittest
from unittest.mock import patch

from linsba.observations import SshdConfigObservation, observe_sshd_config


class TestSshdObservation(unittest.TestCase):
    """Test suite for observe_sshd_config parser and observation model."""

    def test_observe_valid_values(self):
        """Case 1: All valid OpenSSH PermitRootLogin settings parse to canonical lowercase values."""
        cases = [
            ("PermitRootLogin no\n", "no"),
            ("PermitRootLogin yes\n", "yes"),
            ("PermitRootLogin prohibit-password\n", "prohibit-password"),
            ("PermitRootLogin without-password\n", "prohibit-password"),
            ("PermitRootLogin forced-commands-only\n", "forced-commands-only"),
        ]
        for content, expected in cases:
            with self.subTest(content=content, expected=expected):
                obs = observe_sshd_config(sshd_config_content=content)
                self.assertFalse(obs.is_malformed)
                self.assertIsNone(obs.error)
                self.assertEqual(obs.permit_root_login, expected)

    def test_observe_case_insensitivity(self):
        """Case 2: Keyword and value matching are case-insensitive."""
        variations = [
            "permitrootlogin NO\n",
            "PERMITROOTLOGIN No\n",
            "PermitRootLogin YES\n",
            "PermitRootLogin Prohibit-Password\n",
        ]
        expected_values = ["no", "no", "yes", "prohibit-password"]
        for content, expected in zip(variations, expected_values):
            obs = observe_sshd_config(sshd_config_content=content)
            self.assertFalse(obs.is_malformed)
            self.assertEqual(obs.permit_root_login, expected)

    def test_observe_whitespace_tabs_quotes_and_equals(self):
        """Case 3: Arguments separated by spaces, tabs, '=', or enclosed in double quotes parse cleanly."""
        samples = [
            (" \t  PermitRootLogin \t  no   \t \n", "no"),
            ("PermitRootLogin=no\n", "no"),
            ("PermitRootLogin = no\n", "no"),
            ('PermitRootLogin "no"\n', "no"),
            ('PermitRootLogin "prohibit-password"\n', "prohibit-password"),
        ]
        for content, expected in samples:
            obs = observe_sshd_config(sshd_config_content=content)
            self.assertFalse(obs.is_malformed)
            self.assertEqual(obs.permit_root_login, expected)

    def test_observe_commented_directive_ignored(self):
        """Case 4: Directives commented out with '#' are ignored."""
        content = (
            "# PermitRootLogin yes\n"
            "# PermitRootLogin prohibit-password\n"
            "PermitRootLogin no\n"
        )
        obs = observe_sshd_config(sshd_config_content=content)
        self.assertFalse(obs.is_malformed)
        self.assertEqual(obs.permit_root_login, "no")

        # Comment-only file leaves directive absent (None)
        comment_only = "# PermitRootLogin no\n# PermitRootLogin yes\n"
        obs_comment = observe_sshd_config(sshd_config_content=comment_only)
        self.assertFalse(obs_comment.is_malformed)
        self.assertIsNone(obs_comment.permit_root_login)

    def test_observe_missing_directive(self):
        """Case 5: Configuration with other directives but no PermitRootLogin returns None without error."""
        content = (
            "Port 22\n"
            "LogLevel INFO\n"
            "X11Forwarding no\n"
        )
        obs = observe_sshd_config(sshd_config_content=content)
        self.assertFalse(obs.is_malformed)
        self.assertIsNone(obs.error)
        self.assertIsNone(obs.permit_root_login)
        self.assertEqual(obs.raw_line_count, 3)

    def test_observe_empty_configuration(self):
        """Case 6: Completely empty configuration returns None with raw_line_count=0."""
        obs = observe_sshd_config(sshd_config_content="")
        self.assertFalse(obs.is_malformed)
        self.assertIsNone(obs.error)
        self.assertIsNone(obs.permit_root_login)
        self.assertEqual(obs.raw_line_count, 0)

    def test_observe_unreadable_file_oserror(self):
        """Case 7: Missing or unreadable configuration file records error safely."""
        obs = observe_sshd_config(sshd_config_path="/non_existent/path/sshd_config")
        self.assertIsNotNone(obs.error)
        self.assertIsNone(obs.permit_root_login)
        self.assertEqual(obs.source, "/non_existent/path/sshd_config")

    def test_observe_mocked_oserror_reading_file(self):
        """Case 8: Mocked OSError (e.g. PermissionError) caught safely."""
        with patch("builtins.open", side_effect=PermissionError("Permission denied")):
            obs = observe_sshd_config(sshd_config_path="/etc/ssh/sshd_config")
            self.assertIsNotNone(obs.error)
            self.assertIn("Could not read sshd_config file", obs.error)
            self.assertIsNone(obs.permit_root_login)

    def test_observe_invalid_or_unrecognized_value_marks_malformed(self):
        """Case 9: Unrecognized directive value marks observation as malformed."""
        content = "PermitRootLogin banana\n"
        obs = observe_sshd_config(sshd_config_content=content)
        self.assertTrue(obs.is_malformed)
        self.assertIsNotNone(obs.error)
        self.assertIn("banana", obs.error)
        self.assertIsNone(obs.permit_root_login)

    def test_observe_single_quotes_and_mismatched_quotes_rejected(self):
        """Case 9b: Single quotes and mismatched double quotes are rejected as malformed."""
        # Single quotes: OpenSSH sshd_config(5) documents only double quotes for arguments
        content_single = "PermitRootLogin 'no'\n"
        obs_single = observe_sshd_config(sshd_config_content=content_single)
        self.assertTrue(obs_single.is_malformed)
        self.assertIsNotNone(obs_single.error)
        self.assertIn("'no'", obs_single.error)
        self.assertIsNone(obs_single.permit_root_login)

        # Mismatched double quotes
        content_mismatched = 'PermitRootLogin "no\n'
        obs_mismatched = observe_sshd_config(sshd_config_content=content_mismatched)
        self.assertTrue(obs_mismatched.is_malformed)
        self.assertIsNotNone(obs_mismatched.error)
        self.assertIn("quotes", obs_mismatched.error.lower())
        self.assertIsNone(obs_mismatched.permit_root_login)

    def test_observe_missing_value_marks_malformed(self):
        """Case 10: Directive without any value marks observation as malformed."""
        content = "PermitRootLogin\n"
        obs = observe_sshd_config(sshd_config_content=content)
        self.assertTrue(obs.is_malformed)
        self.assertIsNotNone(obs.error)
        self.assertIn("missing value", obs.error.lower())
        self.assertIsNone(obs.permit_root_login)

    def test_observe_first_match_wins(self):
        """Case 11: OpenSSH semantics: first active directive encountered takes precedence."""
        content_no_first = "PermitRootLogin no\nPermitRootLogin yes\n"
        obs_no = observe_sshd_config(sshd_config_content=content_no_first)
        self.assertEqual(obs_no.permit_root_login, "no")

        content_yes_first = "PermitRootLogin yes\nPermitRootLogin no\n"
        obs_yes = observe_sshd_config(sshd_config_content=content_yes_first)
        self.assertEqual(obs_yes.permit_root_login, "yes")

    def test_observe_unrelated_directives_strictly_not_retained(self):
        """Case 12: Zero unnecessary retention - unrelated configuration lines are not stored."""
        confidential_key = "HostKey /etc/ssh/ssh_host_confidential_rsa_key"
        content = (
            f"{confidential_key}\n"
            "Banner /etc/custom_banner\n"
            "PermitRootLogin no\n"
        )
        obs = observe_sshd_config(sshd_config_content=content)
        self.assertEqual(obs.permit_root_login, "no")
        # Ensure obs does not store arbitrary config lines
        obs_dict = obs.__dict__
        for val in obs_dict.values():
            self.assertNotIn(confidential_key, str(val))

    # -------------------------------------------------------------------------
    # PasswordAuthentication Observation Tests
    # -------------------------------------------------------------------------
    def test_observe_password_auth_valid_no(self):
        """Case 13: PasswordAuthentication no parses cleanly."""
        obs = observe_sshd_config(sshd_config_content="PasswordAuthentication no\n")
        self.assertFalse(obs.is_malformed)
        self.assertIsNone(obs.error)
        self.assertEqual(obs.password_authentication, "no")

    def test_observe_password_auth_valid_yes(self):
        """Case 14: PasswordAuthentication yes parses cleanly."""
        obs = observe_sshd_config(sshd_config_content="PasswordAuthentication yes\n")
        self.assertFalse(obs.is_malformed)
        self.assertIsNone(obs.error)
        self.assertEqual(obs.password_authentication, "yes")

    def test_observe_password_auth_case_insensitivity(self):
        """Case 15: Keyword and value case-insensitivity for PasswordAuthentication."""
        for variation, expected in [
            ("passwordauthentication NO\n", "no"),
            ("PASSWORDAUTHENTICATION No\n", "no"),
            ("PasswordAuthentication YES\n", "yes"),
        ]:
            with self.subTest(variation=variation):
                obs = observe_sshd_config(sshd_config_content=variation)
                self.assertFalse(obs.is_malformed)
                self.assertEqual(obs.password_authentication, expected)

    def test_observe_password_auth_whitespace_tabs(self):
        """Case 16: Spaces and tabs around PasswordAuthentication keyword and value."""
        obs = observe_sshd_config(sshd_config_content=" \t  PasswordAuthentication \t  no   \t \n")
        self.assertFalse(obs.is_malformed)
        self.assertEqual(obs.password_authentication, "no")

    def test_observe_password_auth_equals_delimiter(self):
        """Case 17: Equal sign delimiter with and without spaces."""
        for content, expected in [
            ("PasswordAuthentication=no\n", "no"),
            ("PasswordAuthentication = yes\n", "yes"),
        ]:
            with self.subTest(content=content):
                obs = observe_sshd_config(sshd_config_content=content)
                self.assertFalse(obs.is_malformed)
                self.assertEqual(obs.password_authentication, expected)

    def test_observe_password_auth_double_quotes(self):
        """Case 18: Double quotes around PasswordAuthentication values are accepted."""
        for content, expected in [
            ('PasswordAuthentication "no"\n', "no"),
            ('PasswordAuthentication "yes"\n', "yes"),
        ]:
            with self.subTest(content=content):
                obs = observe_sshd_config(sshd_config_content=content)
                self.assertFalse(obs.is_malformed)
                self.assertEqual(obs.password_authentication, expected)

    def test_observe_password_auth_single_quotes_rejected(self):
        """Case 19: Single quotes on PasswordAuthentication are rejected as malformed."""
        obs = observe_sshd_config(sshd_config_content="PasswordAuthentication 'no'\n")
        self.assertTrue(obs.is_malformed)
        self.assertIsNotNone(obs.error)
        self.assertIn("'no'", obs.error)
        self.assertIsNone(obs.password_authentication)

    def test_observe_password_auth_comments_ignored(self):
        """Case 20: Commented PasswordAuthentication directives are ignored."""
        content = (
            "# PasswordAuthentication yes\n"
            "PasswordAuthentication no\n"
        )
        obs = observe_sshd_config(sshd_config_content=content)
        self.assertFalse(obs.is_malformed)
        self.assertEqual(obs.password_authentication, "no")

        comment_only = "# PasswordAuthentication no\n# PasswordAuthentication yes\n"
        obs_comment = observe_sshd_config(sshd_config_content=comment_only)
        self.assertFalse(obs_comment.is_malformed)
        self.assertIsNone(obs_comment.password_authentication)

    def test_observe_password_auth_first_occurrence_wins(self):
        """Case 21: First occurrence of PasswordAuthentication takes precedence."""
        content_no_first = "PasswordAuthentication no\nPasswordAuthentication yes\n"
        obs_no = observe_sshd_config(sshd_config_content=content_no_first)
        self.assertEqual(obs_no.password_authentication, "no")

        content_yes_first = "PasswordAuthentication yes\nPasswordAuthentication no\n"
        obs_yes = observe_sshd_config(sshd_config_content=content_yes_first)
        self.assertEqual(obs_yes.password_authentication, "yes")

    def test_observe_both_ssh_directives_captured_in_single_pass(self):
        """Case 22: Both PermitRootLogin and PasswordAuthentication captured in a single pass."""
        content = (
            "PermitRootLogin no\n"
            "HostKey /etc/ssh/ssh_host_ed25519_key\n"
            "PasswordAuthentication yes\n"
        )
        obs = observe_sshd_config(sshd_config_content=content)
        self.assertFalse(obs.is_malformed)
        self.assertIsNone(obs.error)
        self.assertEqual(obs.permit_root_login, "no")
        self.assertEqual(obs.password_authentication, "yes")

        # Reverse order
        content_rev = (
            "PasswordAuthentication no\n"
            "Port 22\n"
            "PermitRootLogin prohibit-password\n"
        )
        obs_rev = observe_sshd_config(sshd_config_content=content_rev)
        self.assertFalse(obs_rev.is_malformed)
        self.assertIsNone(obs_rev.error)
        self.assertEqual(obs_rev.password_authentication, "no")
        self.assertEqual(obs_rev.permit_root_login, "prohibit-password")

    def test_observe_password_auth_unrelated_directives_strictly_not_retained(self):
        """Case 23: Unrelated directives (HostKey, Banner, Ciphers, Port) are strictly not retained."""
        unrelated_lines = [
            "HostKey /etc/ssh/ssh_host_rsa_key",
            "Banner /etc/issue.net",
            "Ciphers aes256-gcm@openssh.com",
            "Port 2222",
            "AuthorizedKeysFile .ssh/authorized_keys",
        ]
        content = "\n".join(unrelated_lines) + "\nPasswordAuthentication no\n"
        obs = observe_sshd_config(sshd_config_content=content)
        self.assertFalse(obs.is_malformed)
        self.assertEqual(obs.password_authentication, "no")
        obs_dict = obs.__dict__
        for line in unrelated_lines:
            for val in obs_dict.values():
                self.assertNotIn(line, str(val))


    def test_observe_password_auth_invalid_value_marks_malformed(self):
        """Case 24: Unrecognized PasswordAuthentication value marks observation as malformed."""
        content = "PasswordAuthentication banana\n"
        obs = observe_sshd_config(sshd_config_content=content)
        self.assertTrue(obs.is_malformed)
        self.assertIsNotNone(obs.error)
        self.assertIn("banana", obs.error)
        self.assertIsNone(obs.password_authentication)


if __name__ == "__main__":

    unittest.main()

