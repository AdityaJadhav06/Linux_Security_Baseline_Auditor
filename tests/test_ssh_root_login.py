from tests.host_fixtures import compliant_host
from linsba.observations import ServiceStateObservation
from linsba.observations import ServiceBootObservation
import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from linsba.checks import check_ssh_root_login
from linsba.cli import determine_exit_code, format_human_readable, main, run_audit
from linsba.models import FindingStatus
from linsba.observations import FileMetadataObservation, ServiceStateObservation


class TestSshRootLogin(unittest.TestCase):
    """Test suite for SSH-001 root SSH login policy and configuration auditing."""

    # -------------------------------------------------------------------------
    # PASS Cases
    # -------------------------------------------------------------------------
    def test_pass_permit_root_login_no(self):
        """Case 1: PASS - PermitRootLogin is explicitly configured to 'no'."""
        config = "PermitRootLogin no\n"
        findings = check_ssh_root_login(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.PASS)
        self.assertEqual(f.control_id, "SSH-001")
        self.assertIn("no", f.observed.lower())

    # -------------------------------------------------------------------------
    # FAIL Cases
    # -------------------------------------------------------------------------
    def test_fail_permit_root_login_yes(self):
        """Case 2: FAIL - PermitRootLogin is set to 'yes' (root password/key login allowed)."""
        config = "PermitRootLogin yes\n"
        findings = check_ssh_root_login(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertEqual(f.control_id, "SSH-001")
        self.assertIn("yes", f.observed.lower())
        self.assertIsNotNone(f.remediation)
        self.assertIn("PermitRootLogin no", f.remediation)

    def test_fail_permit_root_login_prohibit_password(self):
        """Case 3: FAIL - PermitRootLogin is set to 'prohibit-password' (key login still allowed)."""
        config = "PermitRootLogin prohibit-password\n"
        findings = check_ssh_root_login(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertEqual(f.control_id, "SSH-001")
        self.assertIn("prohibit-password", f.observed.lower())
        self.assertIsNotNone(f.remediation)
        self.assertIn("PermitRootLogin no", f.remediation)

    def test_fail_permit_root_login_forced_commands_only(self):
        """Case 4: FAIL - PermitRootLogin is set to 'forced-commands-only' (root login permitted for forced commands)."""
        config = "PermitRootLogin forced-commands-only\n"
        findings = check_ssh_root_login(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertEqual(f.control_id, "SSH-001")
        self.assertIn("forced-commands-only", f.observed.lower())
        self.assertIsNotNone(f.remediation)
        self.assertIn("PermitRootLogin no", f.remediation)

    # -------------------------------------------------------------------------
    # UNKNOWN Cases
    # -------------------------------------------------------------------------
    def test_unknown_directive_absent(self):
        """Case 5: UNKNOWN - PermitRootLogin directive is absent from configuration."""
        config = (
            "Port 22\n"
            "LogLevel INFO\n"
            "X11Forwarding no\n"
        )
        findings = check_ssh_root_login(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertEqual(f.control_id, "SSH-001")
        self.assertIn("absent", f.observed.lower())

    def test_unknown_empty_configuration(self):
        """Case 6: UNKNOWN - sshd_config is completely empty."""
        findings = check_ssh_root_login(sshd_config_content="")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertEqual(f.control_id, "SSH-001")
        self.assertIn("empty", f.observed.lower())

    def test_unknown_configuration_unreadable_oserror(self):
        """Case 7: UNKNOWN - Configuration file does not exist or unreadable."""
        findings = check_ssh_root_login(sshd_config_path="/non_existent_dir/sshd_config")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertEqual(f.control_id, "SSH-001")

    def test_unknown_malformed_directive_value(self):
        """Case 8: UNKNOWN - PermitRootLogin has an unrecognized or malformed value."""
        config = "PermitRootLogin invalid_random_val\n"
        findings = check_ssh_root_login(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertEqual(f.control_id, "SSH-001")
        self.assertIn("invalid", f.observed.lower())

    # -------------------------------------------------------------------------
    # Parsing Semantics
    # -------------------------------------------------------------------------
    def test_parsing_leading_trailing_whitespace_and_tabs(self):
        """Case 9: Parsing - Leading/trailing spaces and tabs around directive and value."""
        config = " \t  PermitRootLogin \t  no   \t \n"
        findings = check_ssh_root_login(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.PASS)

    def test_parsing_commented_directive_ignored(self):
        """Case 10: Parsing - Commented directives '#' must be ignored."""
        config_with_active = (
            "# PermitRootLogin yes\n"
            "# PermitRootLogin prohibit-password\n"
            "PermitRootLogin no\n"
        )
        findings = check_ssh_root_login(sshd_config_content=config_with_active)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.PASS)

        config_comments_only = (
            "# PermitRootLogin no\n"
            "# PermitRootLogin yes\n"
        )
        findings_comments_only = check_ssh_root_login(sshd_config_content=config_comments_only)
        self.assertEqual(len(findings_comments_only), 1)
        self.assertEqual(findings_comments_only[0].status, FindingStatus.UNKNOWN)

    def test_parsing_case_insensitivity(self):
        """Case 11: Parsing - Directive keyword and value are case-insensitive."""
        for variation in ["permitrootlogin NO\n", "PERMITROOTLOGIN No\n", "PermitRootLogin NO\n"]:
            findings = check_ssh_root_login(sshd_config_content=variation)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].status, FindingStatus.PASS)

    def test_parsing_multiple_directives_first_match_wins(self):
        """Case 12: Parsing - OpenSSH semantics: first obtained directive takes precedence."""
        # First match is 'no' -> PASS
        config_first_no = (
            "PermitRootLogin no\n"
            "PermitRootLogin yes\n"
        )
        findings_first_no = check_ssh_root_login(sshd_config_content=config_first_no)
        self.assertEqual(len(findings_first_no), 1)
        self.assertEqual(findings_first_no[0].status, FindingStatus.PASS)

        # First match is 'yes' -> FAIL
        config_first_yes = (
            "PermitRootLogin yes\n"
            "PermitRootLogin no\n"
        )
        findings_first_yes = check_ssh_root_login(sshd_config_content=config_first_yes)
        self.assertEqual(len(findings_first_yes), 1)
        self.assertEqual(findings_first_yes[0].status, FindingStatus.FAIL)

    # -------------------------------------------------------------------------
    # Contract & Security
    # -------------------------------------------------------------------------
    def test_contract_control_id_and_title(self):
        """Case 13: Contract - Verify control_id is SSH-001 and title is descriptive."""
        config = "PermitRootLogin no\n"
        findings = check_ssh_root_login(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.control_id, "SSH-001")
        self.assertTrue("root" in f.title.lower() and "ssh" in f.title.lower())

    def test_contract_fields_and_remediation_on_fail(self):
        """Case 14: Contract - expected, observed, evidence, and remediation present."""
        config = "PermitRootLogin yes\n"
        findings = check_ssh_root_login(sshd_config_content=config)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.control_id, "SSH-001")
        self.assertTrue(len(f.expected) > 0)
        self.assertTrue(len(f.observed) > 0)
        self.assertTrue(len(f.evidence) > 0)
        self.assertIsNotNone(f.remediation)
        self.assertIn("PermitRootLogin no", f.remediation)

    def test_no_unrelated_configuration_data_leakage(self):
        """Case 15: Security - Findings must not leak unrelated configuration lines or keys."""
        unrelated_secret_key = "HostKey /etc/ssh/ssh_host_ed25519_key"
        unrelated_banner = "Banner /etc/custom_confidential_issue_banner"
        config = (
            f"{unrelated_secret_key}\n"
            f"{unrelated_banner}\n"
            "PermitRootLogin yes\n"
        )
        findings = check_ssh_root_login(sshd_config_content=config)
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


class TestSshRootLoginPipelineIntegration(unittest.TestCase):
    """Pipeline and CLI integration tests for SSH-001."""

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
        self.compliant_sshd = "PermitRootLogin no\nPasswordAuthentication no\n"
        self.non_compliant_sshd = "PermitRootLogin yes\nPasswordAuthentication no\n"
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

    def test_run_audit_pipeline_ssh001_pass(self):
        """Full audit pipeline with PermitRootLogin no yields PASS for SSH-001 and exit code 0."""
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
        ssh_findings = [f for f in findings if f.control_id == "SSH-001"]
        self.assertEqual(len(ssh_findings), 1)
        self.assertEqual(ssh_findings[0].status, FindingStatus.PASS)
        self.assertIn("no", ssh_findings[0].observed.lower())
        self.assertEqual(determine_exit_code(findings), 0)

    def test_run_audit_pipeline_ssh001_fail(self):
        """Full audit pipeline with PermitRootLogin yes yields FAIL for SSH-001 and exit code 1."""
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
        ssh_findings = [f for f in findings if f.control_id == "SSH-001"]
        self.assertEqual(len(ssh_findings), 1)
        self.assertEqual(ssh_findings[0].status, FindingStatus.FAIL)
        self.assertIn("yes", ssh_findings[0].observed.lower())
        self.assertEqual(determine_exit_code(findings), 1)

    def test_run_audit_pipeline_ssh001_unknown_directive_absent(self):
        """Full audit pipeline with absent directive yields UNKNOWN for SSH-001 and exit code 2."""
        config_no_directive = "Port 22\nLogLevel INFO\nPasswordAuthentication no\n"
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
        ssh_findings = [f for f in findings if f.control_id == "SSH-001"]
        self.assertEqual(len(ssh_findings), 1)
        self.assertEqual(ssh_findings[0].status, FindingStatus.UNKNOWN)
        # All other controls PASS; single UNKNOWN produces exit code 2
        self.assertEqual(determine_exit_code(findings), 2)

    def test_cli_human_readable_output_formatting(self):
        """Human-readable formatting displays [FAIL] SSH-001 with remediation and summary."""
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
        self.assertIn("[FAIL] SSH-001 - Root SSH login", output)
        self.assertIn("Remediation: Set 'PermitRootLogin no'", output)
        self.assertIn("Audit Summary: 17 finding(s)", output)

    def test_cli_json_output_structure_and_no_leak(self):
        """JSON output contains structured SSH-001 finding and no unrelated config data."""
        unrelated_line = "HostKey /etc/ssh/secret_custom_key"
        config_with_unrelated = f"{unrelated_line}\nPermitRootLogin yes\nPasswordAuthentication no\n"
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
        ssh_items = [item for item in parsed if item["control_id"] == "SSH-001"]
        self.assertEqual(len(ssh_items), 1)
        self.assertEqual(ssh_items[0]["status"], "FAIL")
        self.assertIn("PermitRootLogin no", ssh_items[0]["remediation"])
        self.assertNotIn("secret_custom_key", json_output)

    def test_cli_main_sshd_config_path_flag_forwarding(self):
        """CLI main() parses --sshd-config-path and forwards it to run_audit(**compliant_host(), )."""
        with patch("linsba.cli.run_audit") as mock_run_audit:
            mock_run_audit.return_value = []
            with redirect_stdout(io.StringIO()):
                main(["audit", "--sshd-config-path", "tests/fixtures/custom_sshd.txt"])
            mock_run_audit.assert_called_once()
            _, kwargs = mock_run_audit.call_args
            self.assertEqual(kwargs.get("sshd_config_path"), "tests/fixtures/custom_sshd.txt")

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
            self.assertIn("[PASS] SSH-001", buf.getvalue())

    def test_cli_main_exit_code_one_when_ssh001_fails(self):
        """CLI main() returns exit code 1 when SSH-001 fails."""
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
            self.assertIn("[FAIL] SSH-001", buf.getvalue())

    def test_cli_main_exit_code_two_when_ssh001_unknown_and_no_fail(self):
        """CLI main() returns exit code 2 when SSH-001 is UNKNOWN and no control fails."""
        with patch("linsba.cli.run_audit") as mock_run_audit:
            mock_run_audit.return_value = run_audit(**compliant_host(),
                audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
                audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
                prohibited_services=[],
                passwd_content=self.passwd_content,
                shadow_content=self.compliant_shadow,
                sshd_config_content="Port 22\nPasswordAuthentication no\n",
                sshd_metadata_observation=self.compliant_sshd_metadata,
                ssh_service_observation=self.compliant_ssh_service,
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                exit_code = main(["audit"])
            self.assertEqual(exit_code, 2)
            self.assertIn("[UNKNOWN] SSH-001", buf.getvalue())



if __name__ == "__main__":
    unittest.main()
