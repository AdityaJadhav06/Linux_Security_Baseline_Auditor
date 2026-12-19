from tests.host_fixtures import compliant_host
from linsba.observations import ServiceStateObservation
from linsba.observations import ServiceBootObservation
import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from linsba.checks import check_ssh_password_auth
from linsba.cli import determine_exit_code, format_human_readable, main, run_audit
from linsba.models import FindingStatus
from linsba.observations import (
    FileMetadataObservation,
    ServiceStateObservation,
    SshdConfigObservation,
    observe_sshd_config,
)


class TestSshPasswordAuth(unittest.TestCase):
    """Test suite for SSH-002 SSH password authentication policy and configuration auditing."""

    # -------------------------------------------------------------------------
    # PASS Cases
    # -------------------------------------------------------------------------
    def test_pass_password_authentication_no(self):
        """Case 1: PASS - PasswordAuthentication is explicitly configured to 'no'."""
        config = "PasswordAuthentication no\n"
        findings = check_ssh_password_auth(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.PASS)
        self.assertEqual(f.control_id, "SSH-002")
        self.assertIn("no", f.observed.lower())

    # -------------------------------------------------------------------------
    # FAIL Cases
    # -------------------------------------------------------------------------
    def test_fail_password_authentication_yes(self):
        """Case 2: FAIL - PasswordAuthentication is set to 'yes' (password login allowed)."""
        config = "PasswordAuthentication yes\n"
        findings = check_ssh_password_auth(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertEqual(f.control_id, "SSH-002")
        self.assertIn("yes", f.observed.lower())
        self.assertIsNotNone(f.remediation)
        self.assertIn("PasswordAuthentication no", f.remediation)

    # -------------------------------------------------------------------------
    # UNKNOWN Cases
    # -------------------------------------------------------------------------
    def test_unknown_directive_absent(self):
        """Case 3: UNKNOWN - PasswordAuthentication directive is absent from configuration."""
        config = (
            "Port 22\n"
            "LogLevel INFO\n"
            "PermitRootLogin no\n"
        )
        findings = check_ssh_password_auth(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertEqual(f.control_id, "SSH-002")
        self.assertIn("absent", f.observed.lower())

    def test_unknown_empty_configuration(self):
        """Case 4: UNKNOWN - sshd_config is completely empty."""
        findings = check_ssh_password_auth(sshd_config_content="")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertEqual(f.control_id, "SSH-002")
        self.assertIn("empty", f.observed.lower())

    def test_unknown_configuration_unreadable_oserror(self):
        """Case 5: UNKNOWN - Configuration file does not exist or is unreadable."""
        findings = check_ssh_password_auth(sshd_config_path="/non_existent_dir/sshd_config")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertEqual(f.control_id, "SSH-002")

    def test_unknown_malformed_directive_value(self):
        """Case 6: UNKNOWN - PasswordAuthentication has an unrecognized or malformed value."""
        config = "PasswordAuthentication banana\n"
        findings = check_ssh_password_auth(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertEqual(f.control_id, "SSH-002")
        self.assertTrue(
            "invalid" in f.observed.lower() or "unrecognized" in f.observed.lower()
        )

    # -------------------------------------------------------------------------
    # Parsing Semantics
    # -------------------------------------------------------------------------
    def test_parsing_leading_trailing_whitespace_and_tabs(self):
        """Case 7: Parsing - Leading/trailing spaces and tabs around directive and value."""
        config = " \t  PasswordAuthentication \t  no   \t \n"
        findings = check_ssh_password_auth(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.PASS)

    def test_parsing_commented_directive_ignored(self):
        """Case 8: Parsing - Commented directives '#' must be ignored."""
        config_with_active = (
            "# PasswordAuthentication yes\n"
            "PasswordAuthentication no\n"
        )
        findings = check_ssh_password_auth(sshd_config_content=config_with_active)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.PASS)

        config_comments_only = (
            "# PasswordAuthentication no\n"
            "# PasswordAuthentication yes\n"
        )
        findings_comments_only = check_ssh_password_auth(sshd_config_content=config_comments_only)
        self.assertEqual(len(findings_comments_only), 1)
        self.assertEqual(findings_comments_only[0].status, FindingStatus.UNKNOWN)

    def test_parsing_case_insensitivity(self):
        """Case 9: Parsing - Directive keyword and value are case-insensitive."""
        for variation in [
            "passwordauthentication NO\n",
            "PASSWORDAUTHENTICATION No\n",
            "PasswordAuthentication NO\n",
        ]:
            findings = check_ssh_password_auth(sshd_config_content=variation)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].status, FindingStatus.PASS)

    def test_parsing_equal_sign_delimiter(self):
        """Case 10: Parsing - Equal sign delimiter between keyword and value."""
        config_eq_no = "PasswordAuthentication=no\n"
        findings_eq_no = check_ssh_password_auth(sshd_config_content=config_eq_no)
        self.assertEqual(len(findings_eq_no), 1)
        self.assertEqual(findings_eq_no[0].status, FindingStatus.PASS)

        config_eq_spaces = "PasswordAuthentication = no\n"
        findings_eq_spaces = check_ssh_password_auth(sshd_config_content=config_eq_spaces)
        self.assertEqual(len(findings_eq_spaces), 1)
        self.assertEqual(findings_eq_spaces[0].status, FindingStatus.PASS)

        config_eq_yes = "PasswordAuthentication=yes\n"
        findings_eq_yes = check_ssh_password_auth(sshd_config_content=config_eq_yes)
        self.assertEqual(len(findings_eq_yes), 1)
        self.assertEqual(findings_eq_yes[0].status, FindingStatus.FAIL)

    def test_parsing_double_quotes(self):
        """Case 11: Parsing - Double quotes around value are stripped and accepted."""
        config_quotes_no = 'PasswordAuthentication "no"\n'
        findings_quotes_no = check_ssh_password_auth(sshd_config_content=config_quotes_no)
        self.assertEqual(len(findings_quotes_no), 1)
        self.assertEqual(findings_quotes_no[0].status, FindingStatus.PASS)

        config_quotes_yes = 'PasswordAuthentication "yes"\n'
        findings_quotes_yes = check_ssh_password_auth(sshd_config_content=config_quotes_yes)
        self.assertEqual(len(findings_quotes_yes), 1)
        self.assertEqual(findings_quotes_yes[0].status, FindingStatus.FAIL)

    def test_parsing_single_quotes_rejected(self):
        """Case 12: Parsing - Single quotes are rejected as malformed in OpenSSH sshd_config."""
        config = "PasswordAuthentication 'no'\n"
        findings = check_ssh_password_auth(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.UNKNOWN)

    def test_parsing_multiple_directives_first_match_wins(self):
        """Case 13: Parsing - OpenSSH semantics: first obtained directive takes precedence."""
        # First match is 'no' -> PASS
        config_first_no = (
            "PasswordAuthentication no\n"
            "PasswordAuthentication yes\n"
        )
        findings_first_no = check_ssh_password_auth(sshd_config_content=config_first_no)
        self.assertEqual(len(findings_first_no), 1)
        self.assertEqual(findings_first_no[0].status, FindingStatus.PASS)

        # First match is 'yes' -> FAIL
        config_first_yes = (
            "PasswordAuthentication yes\n"
            "PasswordAuthentication no\n"
        )
        findings_first_yes = check_ssh_password_auth(sshd_config_content=config_first_yes)
        self.assertEqual(len(findings_first_yes), 1)
        self.assertEqual(findings_first_yes[0].status, FindingStatus.FAIL)

    # -------------------------------------------------------------------------
    # Contract & Security
    # -------------------------------------------------------------------------
    def test_contract_control_id_and_title(self):
        """Case 14: Contract - Verify control_id is SSH-002 and title is descriptive."""
        config = "PasswordAuthentication no\n"
        findings = check_ssh_password_auth(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.control_id, "SSH-002")
        title_lower = f.title.lower()
        self.assertTrue("password" in title_lower and ("ssh" in title_lower or "authentication" in title_lower))

    def test_contract_fields_and_remediation_on_fail(self):
        """Case 15: Contract - expected, observed, evidence, and remediation present."""
        config = "PasswordAuthentication yes\n"
        findings = check_ssh_password_auth(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.control_id, "SSH-002")
        self.assertTrue(len(f.expected) > 0)
        self.assertTrue(len(f.observed) > 0)
        self.assertTrue(len(f.evidence) > 0)
        self.assertIsNotNone(f.remediation)
        self.assertIn("PasswordAuthentication no", f.remediation)

    def test_no_unrelated_configuration_data_leakage(self):
        """Case 16: Security - Findings must not leak unrelated configuration lines or keys."""
        unrelated_secret_key = "HostKey /etc/ssh/ssh_host_ed25519_key"
        unrelated_banner = "Banner /etc/custom_confidential_issue_banner"
        config = (
            f"{unrelated_secret_key}\n"
            f"{unrelated_banner}\n"
            "PasswordAuthentication yes\n"
        )
        findings = check_ssh_password_auth(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertNotIn(unrelated_secret_key, f.observed)
        self.assertNotIn(unrelated_secret_key, f.evidence)
        self.assertNotIn(unrelated_banner, f.observed)
        self.assertNotIn(unrelated_banner, f.evidence)
        finding_dict = f.to_dict()
        serialized = json.dumps(finding_dict)
        self.assertNotIn(unrelated_secret_key, serialized)
        self.assertNotIn(unrelated_banner, serialized)

    def test_injected_sshd_observation(self):
        """Case 17: Architectural flexibility - Accepts pre-parsed SshdConfigObservation."""
        obs = SshdConfigObservation(
            source="/etc/ssh/sshd_config",
            permit_root_login="no",
            password_authentication="no",
            raw_line_count=2,
        )
        findings = check_ssh_password_auth(sshd_obs=obs)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].control_id, "SSH-002")
        self.assertEqual(findings[0].status, FindingStatus.PASS)


class TestSshPasswordAuthPipelineIntegration(unittest.TestCase):
    """Pipeline and CLI integration tests for SSH-002."""

    def setUp(self):
        self.passwd_content = (
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
        )
        self.compliant_shadow = (
            "root:!$6$rounds=656000$salt$roothash:19000:0:99999:7:::\n"
            "daemon:*:19000:0:99999:7:::\n"
            "alice:!$6$rounds=656000$salt$alicehash:19000:1:90:7:30::\n"
        )
        self.compliant_sshd = (
            "PermitRootLogin no\n"
            "PasswordAuthentication no\n"
        )
        self.non_compliant_sshd = (
            "PermitRootLogin no\n"
            "PasswordAuthentication yes\n"
        )
        self.compliant_sshd_metadata = FileMetadataObservation(
            source="/etc/ssh/sshd_config",
            uid=0,
            gid=0,
            mode=0o644,
        is_regular=True)
        self.compliant_ssh_service = ServiceStateObservation(
            service="sshd",
            active_state="active",
            sub_state="running",
        )

    def test_run_audit_pipeline_ssh002_appears_in_full_audit(self):
        """SSH-002 is executed and present in the full audit pipeline."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_sshd_metadata,
            ssh_service_observation=self.compliant_ssh_service,
        )
        # AUTH-001 (1) + AUTH-002 (1) + AUTH-003 (1) + AUTH-004 (1) + SSH-001 (1) + SSH-002 (1) + SSH-003 (1) + SSH-004 (1) + SERVICE-001 (1) = 9 findings
        self.assertEqual(len(findings), 17)
        ssh_findings = [f for f in findings if f.control_id == "SSH-002"]
        self.assertEqual(len(ssh_findings), 1)

    def test_run_audit_pipeline_ssh002_pass(self):
        """Full audit pipeline with PasswordAuthentication no yields PASS for SSH-002 and exit code 0."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_sshd_metadata,
            ssh_service_observation=self.compliant_ssh_service,
        )
        self.assertEqual(len(findings), 17)
        ssh_findings = [f for f in findings if f.control_id == "SSH-002"]
        self.assertEqual(len(ssh_findings), 1)
        self.assertEqual(ssh_findings[0].status, FindingStatus.PASS)
        self.assertIn("no", ssh_findings[0].observed.lower())
        self.assertEqual(determine_exit_code(findings), 0)

    def test_run_audit_pipeline_ssh002_fail(self):
        """Full audit pipeline with PasswordAuthentication yes yields FAIL for SSH-002 and exit code 1."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.non_compliant_sshd,
            sshd_metadata_observation=self.compliant_sshd_metadata,
            ssh_service_observation=self.compliant_ssh_service,
        )
        self.assertEqual(len(findings), 17)
        ssh_findings = [f for f in findings if f.control_id == "SSH-002"]
        self.assertEqual(len(ssh_findings), 1)
        self.assertEqual(ssh_findings[0].status, FindingStatus.FAIL)
        self.assertIn("yes", ssh_findings[0].observed.lower())
        self.assertEqual(determine_exit_code(findings), 1)

    def test_run_audit_pipeline_ssh002_unknown_directive_absent(self):
        """Full audit pipeline with absent directive yields UNKNOWN for SSH-002 and exit code 2."""
        config_no_directive = "Port 22\nLogLevel INFO\nPermitRootLogin no\n"
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=config_no_directive,
            sshd_metadata_observation=self.compliant_sshd_metadata,
            ssh_service_observation=self.compliant_ssh_service,
        )
        self.assertEqual(len(findings), 17)
        ssh_findings = [f for f in findings if f.control_id == "SSH-002"]
        self.assertEqual(len(ssh_findings), 1)
        self.assertEqual(ssh_findings[0].status, FindingStatus.UNKNOWN)
        # All other controls PASS; single UNKNOWN produces exit code 2
        self.assertEqual(determine_exit_code(findings), 2)

    def test_cli_human_readable_output_formatting(self):
        """Human-readable formatting displays [FAIL] SSH-002 with remediation and summary."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.non_compliant_sshd,
            sshd_metadata_observation=self.compliant_sshd_metadata,
            ssh_service_observation=self.compliant_ssh_service,
        )
        output = format_human_readable(findings)
        self.assertIn("[FAIL] SSH-002 - SSH password authentication", output)
        self.assertIn("Remediation: Set 'PasswordAuthentication no'", output)
        self.assertIn("Audit Summary: 17 finding(s)", output)

    def test_cli_json_output_structure_and_no_leak(self):
        """JSON output contains structured SSH-002 finding and no unrelated config data."""
        unrelated_line = "HostKey /etc/ssh/secret_custom_key"
        config_with_unrelated = f"{unrelated_line}\nPermitRootLogin no\nPasswordAuthentication yes\n"
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=config_with_unrelated,
            sshd_metadata_observation=self.compliant_sshd_metadata,
            ssh_service_observation=self.compliant_ssh_service,
        )
        json_output = json.dumps([f.to_dict() for f in findings], indent=2)
        parsed = json.loads(json_output)
        ssh_items = [item for item in parsed if item["control_id"] == "SSH-002"]
        self.assertEqual(len(ssh_items), 1)
        self.assertEqual(ssh_items[0]["status"], "FAIL")
        self.assertIn("PasswordAuthentication no", ssh_items[0]["remediation"])
        self.assertNotIn("secret_custom_key", json_output)

    def test_cli_main_exit_code_zero_when_all_pass(self):
        """CLI main() returns exit code 0 when all controls pass."""
        with patch("linsba.cli.run_audit") as mock_run_audit:
            mock_run_audit.return_value = run_audit(**compliant_host(),
                audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
                audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
                prohibited_services=[],
                passwd_content=self.passwd_content,
                shadow_content=self.compliant_shadow,
                sshd_config_content=self.compliant_sshd,
                sshd_metadata_observation=self.compliant_sshd_metadata,
                ssh_service_observation=self.compliant_ssh_service,
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                exit_code = main(["audit"])
            self.assertEqual(exit_code, 0)
            self.assertIn("[PASS] SSH-002", buf.getvalue())

    def test_cli_main_exit_code_one_when_ssh002_fails(self):
        """CLI main() returns exit code 1 when SSH-002 fails."""
        with patch("linsba.cli.run_audit") as mock_run_audit:
            mock_run_audit.return_value = run_audit(**compliant_host(),
                audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
                audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
                prohibited_services=[],
                passwd_content=self.passwd_content,
                shadow_content=self.compliant_shadow,
                sshd_config_content=self.non_compliant_sshd,
                sshd_metadata_observation=self.compliant_sshd_metadata,
                ssh_service_observation=self.compliant_ssh_service,
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                exit_code = main(["audit"])
            self.assertEqual(exit_code, 1)
            self.assertIn("[FAIL] SSH-002", buf.getvalue())

    def test_cli_main_exit_code_two_when_ssh002_unknown_and_no_fail(self):
        """CLI main() returns exit code 2 when SSH-002 is UNKNOWN and no control fails."""
        with patch("linsba.cli.run_audit") as mock_run_audit:
            mock_run_audit.return_value = run_audit(**compliant_host(),
                audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
                audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
                prohibited_services=[],
                passwd_content=self.passwd_content,
                shadow_content=self.compliant_shadow,
                sshd_config_content="Port 22\nPermitRootLogin no\n",
                sshd_metadata_observation=self.compliant_sshd_metadata,
                ssh_service_observation=self.compliant_ssh_service,
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                exit_code = main(["audit"])
            self.assertEqual(exit_code, 2)
            self.assertIn("[UNKNOWN] SSH-002", buf.getvalue())

    def test_ssh001_remains_unaffected_by_ssh002_states(self):
        """SSH-001 evaluation is independent and unaffected by SSH-002 values."""
        # SSH-001 PASS while SSH-002 FAIL
        findings1 = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content="PermitRootLogin no\nPasswordAuthentication yes\n",
        )
        f1_ssh001 = next(f for f in findings1 if f.control_id == "SSH-001")
        f1_ssh002 = next(f for f in findings1 if f.control_id == "SSH-002")
        self.assertEqual(f1_ssh001.status, FindingStatus.PASS)
        self.assertEqual(f1_ssh002.status, FindingStatus.FAIL)

        # SSH-001 FAIL while SSH-002 PASS
        findings2 = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content="PermitRootLogin yes\nPasswordAuthentication no\n",
        )
        f2_ssh001 = next(f for f in findings2 if f.control_id == "SSH-001")
        f2_ssh002 = next(f for f in findings2 if f.control_id == "SSH-002")
        self.assertEqual(f2_ssh001.status, FindingStatus.FAIL)
        self.assertEqual(f2_ssh002.status, FindingStatus.PASS)

    def test_sshd_config_observed_only_once_in_pipeline(self):
        """observe_sshd_config is invoked exactly once during run_audit pipeline."""
        with patch("linsba.cli.observe_sshd_config", wraps=observe_sshd_config) as mock_observe:
            findings = run_audit(**compliant_host(),
                audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
                audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
                prohibited_services=[],
                passwd_content=self.passwd_content,
                shadow_content=self.compliant_shadow,
                sshd_config_content=self.compliant_sshd,
            )
            self.assertEqual(mock_observe.call_count, 1)
            control_ids = [f.control_id for f in findings]
            self.assertIn("SSH-001", control_ids)
            self.assertIn("SSH-002", control_ids)

    def test_unrelated_ssh_config_not_leaked_in_pipeline(self):
        """Unrelated configuration directives do not leak through the full pipeline."""
        unrelated = "AuthorizedKeysCommand /usr/bin/custom_keys_lookup"
        config = f"{unrelated}\nPermitRootLogin no\nPasswordAuthentication no\n"
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=config,
        )
        for f in findings:
            self.assertNotIn(unrelated, f.observed)
            self.assertNotIn(unrelated, f.evidence)
            self.assertNotIn(unrelated, json.dumps(f.to_dict()))


if __name__ == "__main__":
    unittest.main()

