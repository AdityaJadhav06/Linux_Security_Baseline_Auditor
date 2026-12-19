from tests.host_fixtures import compliant_host
from linsba.observations import ServiceStateObservation
from linsba.observations import ServiceBootObservation
"""Unit and integration tests for AUTH-004: Root account state and locked password."""

import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from linsba.checks import check_auth_root_state
from linsba.cli import determine_exit_code, format_human_readable, main, run_audit
from linsba.models import FindingStatus
from linsba.observations import FileMetadataObservation, ServiceStateObservation


class TestAuthRootState(unittest.TestCase):
    """Test suite for AUTH-004 root account state policy and orchestration."""

    def setUp(self):
        self.valid_passwd_root = (
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
        )

    def test_pass_root_uid_zero_and_locked_password(self):
        """Case 1: PASS - Root account has UID 0 and locked password (starts with !)."""
        shadow_content = (
            "root:!$6$rounds=656000$saltsalt$hashedpassword:19000:0:99999:7:::\n"
            "alice:!$6$rounds=656000$saltsalt$hashedpassword:19000:1:90:7:30::\n"
        )
        findings = check_auth_root_state(
            passwd_content=self.valid_passwd_root,
            shadow_content=shadow_content,
        )
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.PASS)
        self.assertEqual(f.control_id, "AUTH-004")
        self.assertIn("root", f.observed.lower())
        self.assertIn("locked", f.observed.lower())

    def test_pass_root_disabled_password_asterisk(self):
        """Case 2: PASS - Root account password field is '*' (password authentication disabled)."""
        shadow_content = (
            "root:*:19000:0:99999:7:::\n"
        )
        findings = check_auth_root_state(
            passwd_content=self.valid_passwd_root,
            shadow_content=shadow_content,
        )
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.PASS)
        self.assertEqual(f.control_id, "AUTH-004")
        self.assertIn("disabled", f.observed.lower())

    def test_fail_root_uid_zero_unlocked_password(self):
        """Case 3: FAIL - Root account has UID 0 but password is unlocked."""
        shadow_content = (
            "root:$6$rounds=656000$saltsalt$unlocked_password_hash:19000:0:99999:7:::\n"
        )
        findings = check_auth_root_state(
            passwd_content=self.valid_passwd_root,
            shadow_content=shadow_content,
        )
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertEqual(f.control_id, "AUTH-004")
        self.assertIn("unlocked", f.observed.lower())
        self.assertIsNotNone(f.remediation)
        self.assertIn("passwd -l root", f.remediation)

    def test_fail_root_missing_from_passwd(self):
        """Case 4: FAIL - Root account is missing from /etc/passwd."""
        passwd_no_root = (
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
        )
        shadow_content = (
            "root:!$6$...:19000:0:99999:7:::\n"
        )
        findings = check_auth_root_state(
            passwd_content=passwd_no_root,
            shadow_content=shadow_content,
        )
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertEqual(f.control_id, "AUTH-004")
        self.assertIn("missing", f.observed.lower())

    def test_fail_root_uid_not_zero(self):
        """Case 5: FAIL - Root account exists but UID is not 0."""
        passwd_root_uid_nonzero = (
            "root:x:1000:1000:root:/root:/bin/bash\n"
        )
        shadow_content = (
            "root:!$6$...:19000:0:99999:7:::\n"
        )
        findings = check_auth_root_state(
            passwd_content=passwd_root_uid_nonzero,
            shadow_content=shadow_content,
        )
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertEqual(f.control_id, "AUTH-004")
        self.assertIn("1000", f.observed)

    def test_fail_root_password_field_empty(self):
        """Case 6: FAIL - Root password field is empty (passwordless root)."""
        shadow_content = (
            "root::19000:0:99999:7:::\n"
        )
        findings = check_auth_root_state(
            passwd_content=self.valid_passwd_root,
            shadow_content=shadow_content,
        )
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertEqual(f.control_id, "AUTH-004")
        self.assertIn("empty", f.observed.lower())
        self.assertIsNotNone(f.remediation)

    def test_unknown_root_missing_from_shadow(self):
        """Case 7: UNKNOWN - Root account exists in passwd but has no shadow entry."""
        shadow_no_root = (
            "daemon:*:19000:0:99999:7:::\n"
            "alice:!$6$...:19000:1:90:7:30::\n"
        )
        findings = check_auth_root_state(
            passwd_content=self.valid_passwd_root,
            shadow_content=shadow_no_root,
        )
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertEqual(f.control_id, "AUTH-004")
        self.assertIn("missing", f.observed.lower())

    def test_unknown_malformed_root_shadow_entry(self):
        """Case 8: UNKNOWN - Root shadow entry is malformed."""
        shadow_malformed = (
            "root:invalid_shadow_without_enough_fields\n"
        )
        findings = check_auth_root_state(
            passwd_content=self.valid_passwd_root,
            shadow_content=shadow_malformed,
        )
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertEqual(f.control_id, "AUTH-004")

    def test_unknown_shadow_file_unavailable(self):
        """Case 9: UNKNOWN - Shadow file does not exist or cannot be read."""
        findings = check_auth_root_state(
            passwd_content=self.valid_passwd_root,
            shadow_path="non_existent_shadow_file.txt",
        )
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertEqual(f.control_id, "AUTH-004")

    def test_unknown_empty_shadow_source(self):
        """Case 10: UNKNOWN - Shadow source is completely empty."""
        findings = check_auth_root_state(
            passwd_content=self.valid_passwd_root,
            shadow_content="",
        )
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertEqual(f.control_id, "AUTH-004")

    def test_unknown_correlation_failure_passwd_malformed(self):
        """Case 11: UNKNOWN - Passwd source is malformed."""
        passwd_malformed = "root:x:not_an_int:0:root:/root:/bin/bash\n"
        shadow_content = "root:!$6$...:19000:0:99999:7:::\n"
        findings = check_auth_root_state(
            passwd_content=passwd_malformed,
            shadow_content=shadow_content,
        )
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertEqual(f.control_id, "AUTH-004")

    def test_contract_and_no_password_hash_leakage(self):
        """Case 12: Security & Contract - AUTH-004 metadata present and secret hashes never leak."""
        secret_hash = "$6$rounds=656000$saltsalt$super_secret_root_password_hash"
        shadow_content = f"root:{secret_hash}:19000:0:99999:7:::\n"
        findings = check_auth_root_state(
            passwd_content=self.valid_passwd_root,
            shadow_content=shadow_content,
        )
        self.assertEqual(len(findings), 1)
        f = findings[0]

        # Contract assertions
        self.assertEqual(f.control_id, "AUTH-004")
        self.assertTrue(len(f.title) > 0)
        self.assertTrue(len(f.expected) > 0)
        self.assertTrue(len(f.observed) > 0)
        self.assertTrue(len(f.evidence) > 0)

        # Security: Sensitive hash never exposed anywhere
        self.assertNotIn(secret_hash, f.observed)
        self.assertNotIn(secret_hash, f.evidence)
        finding_dict = f.to_dict()
        serialized = json.dumps(finding_dict)
        self.assertNotIn(secret_hash, serialized)


class TestAuthRootStatePipelineIntegration(unittest.TestCase):
    """Pipeline and CLI integration tests for AUTH-004."""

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
        self.unlocked_root_shadow = (
            "root:$6$rounds=656000$salt$unlockedroothash:19000:0:99999:7:::\n"
            "daemon:*:19000:0:99999:7:::\n"
            "alice:!$6$rounds=656000$salt$alicehash:19000:1:90:7:30::\n"
        )
        self.compliant_sshd = "PermitRootLogin no\nPasswordAuthentication no\n"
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

    def test_run_audit_pipeline_auth004_pass(self):
        """Full pipeline with locked root password produces PASS for AUTH-004 and exit code 0."""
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
        auth004_findings = [f for f in findings if f.control_id == "AUTH-004"]
        self.assertEqual(len(auth004_findings), 1)
        self.assertEqual(auth004_findings[0].status, FindingStatus.PASS)
        self.assertIn("locked", auth004_findings[0].observed.lower())
        self.assertEqual(determine_exit_code(findings), 0)

    def test_run_audit_pipeline_auth004_fail_unlocked(self):
        """Full pipeline with unlocked root password produces FAIL for AUTH-004 and exit code 1."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.unlocked_root_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_sshd_metadata,
            ssh_service_observation=self.compliant_ssh_service,
        )
        self.assertEqual(len(findings), 17)
        auth004_findings = [f for f in findings if f.control_id == "AUTH-004"]
        self.assertEqual(len(auth004_findings), 1)
        self.assertEqual(auth004_findings[0].status, FindingStatus.FAIL)
        self.assertIn("unlocked", auth004_findings[0].observed.lower())
        self.assertEqual(determine_exit_code(findings), 1)

    def test_run_audit_pipeline_auth004_unknown_missing_root_shadow(self):
        """Full pipeline with missing root shadow entry produces UNKNOWN for AUTH-004."""
        shadow_no_root = (
            "daemon:*:19000:0:99999:7:::\n"
            "alice:!$6$rounds=656000$salt$alicehash:19000:1:90:7:30::\n"
        )
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=shadow_no_root,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_sshd_metadata,
            ssh_service_observation=self.compliant_ssh_service,
        )
        self.assertEqual(len(findings), 17)
        auth004_findings = [f for f in findings if f.control_id == "AUTH-004"]
        self.assertEqual(len(auth004_findings), 1)
        self.assertEqual(auth004_findings[0].status, FindingStatus.UNKNOWN)
        # Because AUTH-001, AUTH-002, AUTH-003, SSH-001, SSH-002, SSH-003, SSH-004, SERVICE-001 all PASS, presence of UNKNOWN produces exit code 2
        self.assertEqual(determine_exit_code(findings), 2)

    def test_cli_human_readable_output_formatting(self):
        """Terminal human-readable output formats AUTH-004 correctly with status and summary."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.unlocked_root_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_sshd_metadata,
            ssh_service_observation=self.compliant_ssh_service,
        )
        output = format_human_readable(findings)
        self.assertIn("[FAIL] AUTH-004 - Root account state and locked password", output)
        self.assertIn("Remediation: Lock the root account password", output)
        self.assertIn("Audit Summary: 17 finding(s)", output)


    def test_cli_json_output_auth004_structure_and_no_hash_leak(self):
        """CLI JSON serialization includes AUTH-004 and never leaks secret hashes."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.unlocked_root_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_sshd_metadata,
            ssh_service_observation=self.compliant_ssh_service,
        )
        json_output = json.dumps([f.to_dict() for f in findings], indent=2)
        parsed = json.loads(json_output)
        auth004_items = [item for item in parsed if item["control_id"] == "AUTH-004"]
        self.assertEqual(len(auth004_items), 1)
        item = auth004_items[0]
        self.assertEqual(item["status"], "FAIL")
        self.assertEqual(item["control_id"], "AUTH-004")
        self.assertIn("passwd -l root", item["remediation"])
        self.assertNotIn("unlockedroothash", json_output)
        self.assertNotIn("alicehash", json_output)

    def test_cli_main_exit_code_zero_on_all_pass(self):
        """CLI main() exits 0 when all controls including AUTH-004 pass."""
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
            self.assertIn("[PASS] AUTH-004", buf.getvalue())

    def test_cli_main_json_flag_output(self):
        """CLI main() with --json outputs valid JSON containing AUTH-004."""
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
                exit_code = main(["audit", "--json"])
            self.assertEqual(exit_code, 0)
            parsed = json.loads(buf.getvalue())
            self.assertTrue(any(f["control_id"] == "AUTH-004" for f in parsed))


if __name__ == "__main__":
    unittest.main()
