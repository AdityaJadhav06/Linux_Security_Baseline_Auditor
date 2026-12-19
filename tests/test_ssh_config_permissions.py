from tests.host_fixtures import compliant_host
from linsba.observations import ServiceStateObservation
from linsba.observations import ServiceBootObservation
"""Test suite for SSH-003: SSH Configuration Permissions and Ownership."""

import io
import json
import os
import stat
import unittest
from contextlib import contextmanager, redirect_stdout
from unittest.mock import patch

from linsba.checks import check_ssh_config_permissions
from linsba.cli import determine_exit_code, format_human_readable, main, run_audit
from linsba.models import FindingStatus
from linsba.observations import FileMetadataObservation, ServiceStateObservation


@contextmanager
def mock_filesystem_stat(mode: int = 0o600, uid: int = 0, gid: int = 0, is_symlink: bool = False):
    """Context manager producing a mock os.stat_result for deterministic filesystem testing."""
    file_type = stat.S_IFLNK if is_symlink else stat.S_IFREG
    stat_val = os.stat_result((
        file_type | mode,  # st_mode
        12345,             # st_ino
        67890,             # st_dev
        1,                 # st_nlink
        uid,               # st_uid
        gid,               # st_gid
        1024,              # st_size
        1600000000,        # st_atime
        1600000000,        # st_mtime
        1600000000,        # st_ctime
    ))
    with patch("linsba.observations.platform.system", return_value="Linux"), patch("os.lstat", return_value=stat_val), patch("os.stat", return_value=stat_val):
        yield stat_val


@contextmanager
def mock_filesystem_error(error: Exception):
    """Context manager simulating filesystem errors (e.g. FileNotFoundError, PermissionError)."""
    with patch("linsba.observations.platform.system", return_value="Linux"), patch("os.lstat", side_effect=error), patch("os.stat", side_effect=error):
        yield


class TestSshConfigPermissions(unittest.TestCase):
    """Test suite for SSH-003: SSH configuration file permissions and ownership."""

    # -------------------------------------------------------------------------
    # PASS Cases
    # -------------------------------------------------------------------------
    def test_pass_root_root_0644(self):
        """Case 1: PASS - Owned by root:root with maximum permissible mode 0644."""
        with mock_filesystem_stat(mode=0o644, uid=0, gid=0):
            findings = check_ssh_config_permissions(sshd_config_path="/etc/ssh/sshd_config")
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.status, FindingStatus.PASS)
            self.assertEqual(f.control_id, "SSH-003")
            self.assertIn("0644", f.observed)

    def test_pass_root_root_0640(self):
        """Case 2: PASS - Owned by root:root with restrictive mode 0640 (group read only)."""
        with mock_filesystem_stat(mode=0o640, uid=0, gid=0):
            findings = check_ssh_config_permissions(sshd_config_path="/etc/ssh/sshd_config")
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.status, FindingStatus.PASS)
            self.assertEqual(f.control_id, "SSH-003")
            self.assertIn("0640", f.observed)

    def test_pass_root_root_0600(self):
        """Case 3: PASS - Owned by root:root with strict mode 0600 (owner read/write only)."""
        with mock_filesystem_stat(mode=0o600, uid=0, gid=0):
            findings = check_ssh_config_permissions(sshd_config_path="/etc/ssh/sshd_config")
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.status, FindingStatus.PASS)
            self.assertEqual(f.control_id, "SSH-003")
            self.assertIn("0600", f.observed)

    def test_pass_root_root_0444(self):
        """Case 4: PASS - Owned by root:root with read-only mode 0444."""
        with mock_filesystem_stat(mode=0o444, uid=0, gid=0):
            findings = check_ssh_config_permissions(sshd_config_path="/etc/ssh/sshd_config")
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.status, FindingStatus.PASS)
            self.assertEqual(f.control_id, "SSH-003")
            self.assertIn("0444", f.observed)

    # -------------------------------------------------------------------------
    # FAIL Cases
    # -------------------------------------------------------------------------
    def test_fail_group_writable_0664(self):
        """Case 5: FAIL - Group-writable permissions (0664) permit unauthorized modification."""
        with mock_filesystem_stat(mode=0o664, uid=0, gid=0):
            findings = check_ssh_config_permissions(sshd_config_path="/etc/ssh/sshd_config")
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.status, FindingStatus.FAIL)
            self.assertEqual(f.control_id, "SSH-003")
            self.assertTrue("group" in f.observed.lower() or "0664" in f.observed)
            self.assertIsNotNone(f.remediation)
            self.assertIn("chmod", f.remediation.lower())

    def test_fail_other_writable_0646(self):
        """Case 6: FAIL - Other-writable permissions (0646) permit world modification."""
        with mock_filesystem_stat(mode=0o646, uid=0, gid=0):
            findings = check_ssh_config_permissions(sshd_config_path="/etc/ssh/sshd_config")
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.status, FindingStatus.FAIL)
            self.assertEqual(f.control_id, "SSH-003")
            self.assertTrue("other" in f.observed.lower() or "world" in f.observed.lower() or "0646" in f.observed)
            self.assertIsNotNone(f.remediation)
            self.assertIn("chmod", f.remediation.lower())

    def test_fail_both_group_and_other_writable_0666(self):
        """Case 7: FAIL - Both group and other writable (0666)."""
        with mock_filesystem_stat(mode=0o666, uid=0, gid=0):
            findings = check_ssh_config_permissions(sshd_config_path="/etc/ssh/sshd_config")
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.status, FindingStatus.FAIL)
            self.assertEqual(f.control_id, "SSH-003")
            self.assertIsNotNone(f.remediation)

    def test_fail_wrong_owner_uid(self):
        """Case 8: FAIL - File owner is not root (UID != 0)."""
        with mock_filesystem_stat(mode=0o600, uid=1000, gid=0):
            findings = check_ssh_config_permissions(sshd_config_path="/etc/ssh/sshd_config")
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.status, FindingStatus.FAIL)
            self.assertEqual(f.control_id, "SSH-003")
            self.assertTrue("owner" in f.observed.lower() or "1000" in f.observed)
            self.assertIsNotNone(f.remediation)
            self.assertIn("chown", f.remediation.lower())

    def test_fail_wrong_group_gid(self):
        """Case 9: FAIL - File group is not root (GID != 0)."""
        with mock_filesystem_stat(mode=0o600, uid=0, gid=1000):
            findings = check_ssh_config_permissions(sshd_config_path="/etc/ssh/sshd_config")
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.status, FindingStatus.FAIL)
            self.assertEqual(f.control_id, "SSH-003")
            self.assertTrue("group" in f.observed.lower() or "1000" in f.observed)
            self.assertIsNotNone(f.remediation)
            self.assertIn("chown", f.remediation.lower())

    # -------------------------------------------------------------------------
    # UNKNOWN Cases
    # -------------------------------------------------------------------------
    def test_unknown_file_missing(self):
        """Case 10: UNKNOWN - Target configuration file does not exist."""
        with mock_filesystem_error(FileNotFoundError("No such file or directory")):
            findings = check_ssh_config_permissions(sshd_config_path="/non_existent/sshd_config")
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.status, FindingStatus.UNKNOWN)
            self.assertEqual(f.control_id, "SSH-003")
            self.assertTrue("missing" in f.observed.lower() or "not found" in f.observed.lower() or "exist" in f.observed.lower())

    def test_unknown_stat_raises_oserror(self):
        """Case 11: UNKNOWN - File stat raises PermissionError or OSError."""
        with mock_filesystem_error(PermissionError("Permission denied")):
            findings = check_ssh_config_permissions(sshd_config_path="/etc/ssh/sshd_config")
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.status, FindingStatus.UNKNOWN)
            self.assertEqual(f.control_id, "SSH-003")

    def test_unknown_symlink(self):
        """Case 12: UNKNOWN - sshd_config is a symbolic link (not followed in MVP)."""
        with mock_filesystem_stat(mode=0o644, uid=0, gid=0, is_symlink=True):
            findings = check_ssh_config_permissions(sshd_config_path="/etc/ssh/sshd_config")
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.status, FindingStatus.UNKNOWN)
            self.assertEqual(f.control_id, "SSH-003")
            self.assertIn("symlink", f.observed.lower())

    def test_unknown_incomplete_or_invalid_metadata(self):
        """Case 13: UNKNOWN - Metadata observation has incomplete or unresolvable attributes."""
        # When an observation is passed with incomplete metadata (e.g. error set)
        with mock_filesystem_error(OSError("I/O failure reading inode")):
            findings = check_ssh_config_permissions(sshd_config_path="/etc/ssh/sshd_config")
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.status, FindingStatus.UNKNOWN)
            self.assertEqual(f.control_id, "SSH-003")

    # -------------------------------------------------------------------------
    # Contract & Security
    # -------------------------------------------------------------------------
    def test_contract_control_id_and_title(self):
        """Case 14: Contract - control_id is SSH-003 and title describes SSH permissions."""
        with mock_filesystem_stat(mode=0o644, uid=0, gid=0):
            findings = check_ssh_config_permissions(sshd_config_path="/etc/ssh/sshd_config")
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.control_id, "SSH-003")
            title_lower = f.title.lower()
            self.assertTrue("ssh" in title_lower and ("permission" in title_lower or "ownership" in title_lower))

    def test_contract_fields_and_remediation_on_fail(self):
        """Case 15: Contract - expected, observed, evidence, and remediation present on failure."""
        with mock_filesystem_stat(mode=0o664, uid=1000, gid=1000):
            findings = check_ssh_config_permissions(sshd_config_path="/etc/ssh/sshd_config")
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.control_id, "SSH-003")
            self.assertTrue(len(f.expected) > 0)
            self.assertTrue(len(f.observed) > 0)
            self.assertTrue(len(f.evidence) > 0)
            self.assertIsNotNone(f.remediation)
            self.assertTrue("chown" in f.remediation.lower() or "chmod" in f.remediation.lower())

    def test_no_unrelated_filesystem_information_leakage(self):
        """Case 16: Security - Sensitive host inode/device/timestamp metadata does not leak."""
        with mock_filesystem_stat(mode=0o666, uid=1000, gid=1000):
            findings = check_ssh_config_permissions(sshd_config_path="/etc/ssh/sshd_config")
            self.assertEqual(len(findings), 1)
            f = findings[0]
            finding_dict = f.to_dict()
            serialized = json.dumps(finding_dict)
            self.assertNotIn("12345", serialized)  # inode number
            self.assertNotIn("67890", serialized)  # device number
            self.assertNotIn("1600000000", serialized)  # raw epoch timestamps

    def test_injected_file_metadata_observation(self):
        """Case 17: Architectural flexibility - Accepts pre-computed observation."""
        obs = FileMetadataObservation(
            source="/etc/ssh/sshd_config",
            uid=0,
            gid=0,
            mode=0o644,
            is_symlink=False,
        is_regular=True)
        findings = check_ssh_config_permissions(observation=obs)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].control_id, "SSH-003")
        self.assertEqual(findings[0].status, FindingStatus.PASS)



class TestSshConfigPermissionsPipelineIntegration(unittest.TestCase):
    """Pipeline and CLI integration tests for SSH-003."""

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
        self.compliant_metadata = FileMetadataObservation(
            source="/etc/ssh/sshd_config",
            uid=0,
            gid=0,
            mode=0o644,
        is_regular=True)
        self.non_compliant_metadata = FileMetadataObservation(
            source="/etc/ssh/sshd_config",
            uid=0,
            gid=0,
            mode=0o666,
        is_regular=True)
        self.unknown_metadata_missing = FileMetadataObservation(
            source="/etc/ssh/sshd_config",
            error="Could not stat file '/etc/ssh/sshd_config': [Errno 2] No such file or directory",
        is_regular=True)
        self.unknown_metadata_symlink = FileMetadataObservation(
            source="/etc/ssh/sshd_config",
            uid=0,
            gid=0,
            mode=0o777,
            is_symlink=True,
        is_regular=True)
        self.compliant_ssh_service = ServiceStateObservation(
            service="sshd",
            active_state="active",
            sub_state="running",
        )

    def test_run_audit_pipeline_executes_8_controls_including_ssh003(self):
        """Full audit pipeline executes exactly 9 controls (AUTH-001..004 + SSH-001..004 + SERVICE-001)."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_metadata,
            ssh_service_observation=self.compliant_ssh_service,
        )
        self.assertEqual(len(findings), 17)
        control_ids = [f.control_id for f in findings]
        expected_controls = [
            "AUTH-001", "AUTH-002", "AUTH-003", "AUTH-004",
            "SSH-001", "SSH-002", "SSH-003", "SSH-004", "SERVICE-001",
        ]
        for cid in expected_controls:
            self.assertIn(cid, control_ids)
        self.assertEqual(control_ids.count("SSH-003"), 1)

    def test_run_audit_pipeline_ssh003_pass(self):
        """Full pipeline with root:root 0644 yields PASS for SSH-003 and exit code 0."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_metadata,
            ssh_service_observation=self.compliant_ssh_service,
        )
        self.assertEqual(len(findings), 17)
        ssh003_findings = [f for f in findings if f.control_id == "SSH-003"]
        self.assertEqual(len(ssh003_findings), 1)
        f = ssh003_findings[0]
        self.assertEqual(f.status, FindingStatus.PASS)
        self.assertIn("0644", f.observed)
        self.assertEqual(determine_exit_code(findings), 0)

    def test_run_audit_pipeline_ssh003_restrictive_modes_pass(self):
        """Restrictive modes (0600, 0640, 0444) pass in full pipeline; mode != 0644 is not failure."""
        for mode in (0o600, 0o640, 0o444):
            with self.subTest(mode=oct(mode)):
                obs = FileMetadataObservation(
                    source="/etc/ssh/sshd_config",
                    uid=0,
                    gid=0,
                    mode=mode,
                is_regular=True)
                findings = run_audit(**compliant_host(),
                    audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
                    audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
                    prohibited_services=[],
                    passwd_content=self.passwd_content,
                    shadow_content=self.compliant_shadow,
                    sshd_config_content=self.compliant_sshd,
                    sshd_metadata_observation=obs,
                    ssh_service_observation=self.compliant_ssh_service,
                )
                self.assertEqual(len(findings), 17)
                ssh003_findings = [f for f in findings if f.control_id == "SSH-003"]
                self.assertEqual(ssh003_findings[0].status, FindingStatus.PASS)
                self.assertEqual(determine_exit_code(findings), 0)

    def test_run_audit_pipeline_ssh003_fail_permissions(self):
        """Full pipeline with group/world-writable mode yields FAIL for SSH-003 and exit code 1."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.non_compliant_metadata,
            ssh_service_observation=self.compliant_ssh_service,
        )
        self.assertEqual(len(findings), 17)
        ssh003_findings = [f for f in findings if f.control_id == "SSH-003"]
        self.assertEqual(len(ssh003_findings), 1)
        self.assertEqual(ssh003_findings[0].status, FindingStatus.FAIL)
        self.assertIn("0666", ssh003_findings[0].observed)
        self.assertEqual(determine_exit_code(findings), 1)

    def test_run_audit_pipeline_ssh003_fail_ownership(self):
        """Full pipeline with non-root ownership yields FAIL for SSH-003 and exit code 1."""
        obs = FileMetadataObservation(
            source="/etc/ssh/sshd_config",
            uid=1000,
            gid=0,
            mode=0o640,
        is_regular=True)
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=obs,
            ssh_service_observation=self.compliant_ssh_service,
        )
        self.assertEqual(len(findings), 17)
        ssh003_findings = [f for f in findings if f.control_id == "SSH-003"]
        self.assertEqual(ssh003_findings[0].status, FindingStatus.FAIL)
        self.assertIn("1000", ssh003_findings[0].observed)
        self.assertEqual(determine_exit_code(findings), 1)

    def test_run_audit_pipeline_ssh003_unknown_missing_file(self):
        """Missing sshd_config produces UNKNOWN for SSH-003 and exit code 2 when no control fails."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.unknown_metadata_missing,
            ssh_service_observation=self.compliant_ssh_service,
        )
        self.assertEqual(len(findings), 17)
        ssh003_findings = [f for f in findings if f.control_id == "SSH-003"]
        self.assertEqual(len(ssh003_findings), 1)
        self.assertEqual(ssh003_findings[0].status, FindingStatus.UNKNOWN)
        # All other controls PASS; presence of UNKNOWN results in exit code 2
        self.assertEqual(determine_exit_code(findings), 2)

    def test_run_audit_pipeline_ssh003_unknown_symlink(self):
        """Symlinked sshd_config produces UNKNOWN for SSH-003 and exit code 2."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.unknown_metadata_symlink,
            ssh_service_observation=self.compliant_ssh_service,
        )
        self.assertEqual(len(findings), 17)
        ssh003_findings = [f for f in findings if f.control_id == "SSH-003"]
        self.assertEqual(len(ssh003_findings), 1)
        self.assertEqual(ssh003_findings[0].status, FindingStatus.UNKNOWN)
        self.assertIn("symbolic link", ssh003_findings[0].observed)
        self.assertEqual(determine_exit_code(findings), 2)

    def test_run_audit_pipeline_fail_takes_precedence_over_unknown(self):
        """When another control FAILS and SSH-003 is UNKNOWN, exit code is 1 (FAIL takes precedence)."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content="PermitRootLogin yes\nPasswordAuthentication no\n",
            sshd_metadata_observation=self.unknown_metadata_missing,
            ssh_service_observation=self.compliant_ssh_service,
        )
        self.assertEqual(len(findings), 17)
        ssh001_findings = [f for f in findings if f.control_id == "SSH-001"]
        ssh003_findings = [f for f in findings if f.control_id == "SSH-003"]
        self.assertEqual(ssh001_findings[0].status, FindingStatus.FAIL)
        self.assertEqual(ssh003_findings[0].status, FindingStatus.UNKNOWN)
        self.assertEqual(determine_exit_code(findings), 1)

    def test_cli_human_readable_output_formatting(self):
        """Human-readable formatting displays [FAIL] SSH-003 with remediation and 9-control summary."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.non_compliant_metadata,
            ssh_service_observation=self.compliant_ssh_service,
        )
        output = format_human_readable(findings)
        self.assertIn("[FAIL] SSH-003 - SSH configuration file permissions and ownership", output)
        self.assertIn("Remediation: Run 'chmod 0600", output)
        self.assertIn("Audit Summary: 17 finding(s)", output)

    def test_cli_json_output_structure_and_no_leak(self):
        """JSON output contains structured SSH-003 finding and no filesystem info leaks."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.non_compliant_metadata,
            ssh_service_observation=self.compliant_ssh_service,
        )
        json_output = json.dumps([f.to_dict() for f in findings], indent=2)
        parsed = json.loads(json_output)
        ssh_items = [item for item in parsed if item["control_id"] == "SSH-003"]
        self.assertEqual(len(ssh_items), 1)
        self.assertEqual(ssh_items[0]["status"], "FAIL")
        self.assertIn("chmod 0600", ssh_items[0]["remediation"])
        self.assertIn("mode", ssh_items[0]["details"])
        self.assertEqual(ssh_items[0]["details"]["mode"], "0666")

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
                sshd_metadata_observation=self.compliant_metadata,
                ssh_service_observation=self.compliant_ssh_service,
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                exit_code = main(["audit"])
            self.assertEqual(exit_code, 0)
            self.assertIn("[PASS] SSH-003", buf.getvalue())

    def test_cli_main_exit_code_one_when_ssh003_fails(self):
        """CLI main() returns exit code 1 when SSH-003 fails."""
        with patch("linsba.cli.run_audit") as mock_run_audit:
            mock_run_audit.return_value = run_audit(**compliant_host(),
                audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
                audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
                prohibited_services=[],
                passwd_content=self.passwd_content,
                shadow_content=self.compliant_shadow,
                sshd_config_content=self.compliant_sshd,
                sshd_metadata_observation=self.non_compliant_metadata,
                ssh_service_observation=self.compliant_ssh_service,
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                exit_code = main(["audit"])
            self.assertEqual(exit_code, 1)
            self.assertIn("[FAIL] SSH-003", buf.getvalue())

    def test_cli_main_exit_code_two_when_ssh003_unknown_and_no_fail(self):
        """CLI main() returns exit code 2 when SSH-003 is UNKNOWN and no control fails."""
        with patch("linsba.cli.run_audit") as mock_run_audit:
            mock_run_audit.return_value = run_audit(**compliant_host(),
                audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
                audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
                prohibited_services=[],
                passwd_content=self.passwd_content,
                shadow_content=self.compliant_shadow,
                sshd_config_content=self.compliant_sshd,
                sshd_metadata_observation=self.unknown_metadata_missing,
                ssh_service_observation=self.compliant_ssh_service,
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                exit_code = main(["audit"])
            self.assertEqual(exit_code, 2)
            self.assertIn("[UNKNOWN] SSH-003", buf.getvalue())

    def test_cli_sshd_config_path_controls_ssh001_ssh002_and_ssh003(self):
        """--sshd-config-path is forwarded to run_audit and controls SSH-001, SSH-002, and SSH-003."""
        with patch("linsba.cli.run_audit") as mock_run_audit:
            mock_run_audit.return_value = []
            with redirect_stdout(io.StringIO()):
                main(["audit", "--sshd-config-path", "/custom/etc/sshd_config"])
            mock_run_audit.assert_called_once()
            _, kwargs = mock_run_audit.call_args
            self.assertEqual(kwargs.get("sshd_config_path"), "/custom/etc/sshd_config")

    def test_normal_audit_execution_without_injected_observation(self):
        """Normal audit execution (no injected observation) collects real/mocked filesystem stat."""
        with mock_filesystem_stat(mode=0o640, uid=0, gid=0):
            findings = run_audit(**compliant_host(),
                audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
                audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
                prohibited_services=[],
                passwd_content=self.passwd_content,
                shadow_content=self.compliant_shadow,
                sshd_config_content=self.compliant_sshd,
                sshd_config_path="/etc/ssh/sshd_config",
                ssh_service_observation=self.compliant_ssh_service,
            )
            self.assertEqual(len(findings), 17)
            ssh003 = next(f for f in findings if f.control_id == "SSH-003")
            self.assertEqual(ssh003.status, FindingStatus.PASS)
            self.assertIn("0640", ssh003.observed)
            self.assertEqual(determine_exit_code(findings), 0)


if __name__ == "__main__":
    unittest.main()
