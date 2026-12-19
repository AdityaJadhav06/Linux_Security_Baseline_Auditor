from tests.host_fixtures import compliant_host
from linsba.observations import ServiceBootObservation
import io
import json
import subprocess
import unittest
from contextlib import redirect_stdout
from unittest.mock import MagicMock, patch

from linsba.cli import determine_exit_code, format_human_readable, main, run_audit
from linsba.models import FindingStatus
from linsba.observations import FileMetadataObservation

try:
    from linsba.observations import ServiceStateObservation, observe_service_state
except ImportError:
    ServiceStateObservation = None  # type: ignore
    observe_service_state = None  # type: ignore

try:
    from linsba.policies import evaluate_ssh_service_state_policy
except ImportError:
    evaluate_ssh_service_state_policy = None  # type: ignore

try:
    from linsba.checks import check_ssh_service
except ImportError:
    check_ssh_service = None  # type: ignore


class TestServiceStateObservation(unittest.TestCase):
    """Observation layer tests for SSH-004 (systemctl show ActiveState/SubState)."""

    def test_observe_active_running_parses_correctly(self):
        """Case 1: Observation parses ActiveState=active and SubState=running correctly."""
        self.assertIsNotNone(observe_service_state, "observe_service_state not implemented")
        output = "ActiveState=active\nSubState=running\n"
        obs = observe_service_state(service="sshd", command_output=output)
        self.assertEqual(obs.service, "sshd")
        self.assertEqual(obs.active_state, "active")
        self.assertEqual(obs.sub_state, "running")
        self.assertIsNone(obs.error)

    def test_observe_inactive_dead_parses_correctly(self):
        """Case 2: Observation parses ActiveState=inactive and SubState=dead correctly."""
        self.assertIsNotNone(observe_service_state, "observe_service_state not implemented")
        output = "ActiveState=inactive\nSubState=dead\n"
        obs = observe_service_state(service="sshd", command_output=output)
        self.assertEqual(obs.service, "sshd")
        self.assertEqual(obs.active_state, "inactive")
        self.assertEqual(obs.sub_state, "dead")
        self.assertIsNone(obs.error)

    def test_observe_failed_failed_parses_correctly(self):
        """Case 3: Observation parses ActiveState=failed and SubState=failed correctly."""
        self.assertIsNotNone(observe_service_state, "observe_service_state not implemented")
        output = "ActiveState=failed\nSubState=failed\n"
        obs = observe_service_state(service="sshd", command_output=output)
        self.assertEqual(obs.service, "sshd")
        self.assertEqual(obs.active_state, "failed")
        self.assertEqual(obs.sub_state, "failed")
        self.assertIsNone(obs.error)

    def test_observe_other_valid_states_preserved(self):
        """Case 4: Observation preserves transitional states (activating/start, deactivating/stop)."""
        self.assertIsNotNone(observe_service_state, "observe_service_state not implemented")
        states = [
            ("activating", "start"),
            ("deactivating", "stop"),
            ("reloading", "reload"),
        ]
        for active, sub in states:
            with self.subTest(active=active, sub=sub):
                output = f"ActiveState={active}\nSubState={sub}\n"
                obs = observe_service_state(service="sshd", command_output=output)
                self.assertEqual(obs.active_state, active)
                self.assertEqual(obs.sub_state, sub)
                self.assertIsNone(obs.error)

    def test_observe_missing_activestate_incomplete(self):
        """Case 5: Missing ActiveState directive yields an incomplete observation."""
        self.assertIsNotNone(observe_service_state, "observe_service_state not implemented")
        output = "SubState=running\n"
        obs = observe_service_state(service="sshd", command_output=output)
        self.assertTrue(obs.active_state is None or obs.error is not None)

    def test_observe_missing_substate_incomplete(self):
        """Case 6: Missing SubState directive yields an incomplete observation."""
        self.assertIsNotNone(observe_service_state, "observe_service_state not implemented")
        output = "ActiveState=active\n"
        obs = observe_service_state(service="sshd", command_output=output)
        self.assertTrue(obs.sub_state is None or obs.error is not None)

    def test_observe_empty_output_malformed(self):
        """Case 7: Empty command output yields malformed/error observation."""
        self.assertIsNotNone(observe_service_state, "observe_service_state not implemented")
        obs = observe_service_state(service="sshd", command_output="")
        self.assertIsNotNone(obs.error)

    def test_observe_malformed_command_output(self):
        """Case 8: Malformed or unparseable command output yields error observation."""
        self.assertIsNotNone(observe_service_state, "observe_service_state not implemented")
        output = "Failed to parse unit: Invalid argument\nSome random garbage\n"
        obs = observe_service_state(service="sshd", command_output=output)
        self.assertTrue(obs.error is not None or obs.active_state is None)

    def test_observe_command_execution_failure(self):
        """Case 9: Subprocess failure (non-zero returncode / stderr) yields error observation."""
        self.assertIsNotNone(observe_service_state, "observe_service_state not implemented")
        mock_proc = MagicMock()
        mock_proc.error = None
        mock_proc.code = 1
        mock_proc.output = ""
        mock_proc.stderr = "Failed to connect to bus: No such file or directory\n"
        with patch("linsba.observations.capture_command", return_value=mock_proc):
            obs = observe_service_state(service="sshd")
            self.assertIsNotNone(obs.error)
            self.assertEqual("Service state query failed.", obs.error)

    def test_observe_timeout_or_oserror(self):
        """Case 10: Subprocess timeout or FileNotFoundError (systemctl missing) yields error."""
        self.assertIsNotNone(observe_service_state, "observe_service_state not implemented")
        with patch("linsba.commands.subprocess.Popen", side_effect=FileNotFoundError("No such file or directory: 'systemctl'")):
            obs = observe_service_state(service="sshd")
            self.assertIsNotNone(obs.error)
            self.assertIn("systemctl", obs.error.lower())

        with patch("linsba.commands.subprocess.Popen", side_effect=subprocess.TimeoutExpired(cmd=["systemctl"], timeout=5)):
            obs = observe_service_state(service="sshd")
            self.assertIsNotNone(obs.error)
            self.assertIn("timed out", obs.error.lower())

    def test_observe_sanitization_no_raw_command_retained(self):
        """Case 11: Security - Raw CompletedProcess, env, PIDs, and epoch timestamps are not retained."""
        self.assertIsNotNone(observe_service_state, "observe_service_state not implemented")
        output = "ActiveState=active\nSubState=running\n"
        obs = observe_service_state(service="sshd", command_output=output)
        self.assertFalse(hasattr(obs, "stdout"))
        self.assertFalse(hasattr(obs, "stderr"))
        self.assertFalse(hasattr(obs, "returncode"))
        self.assertFalse(hasattr(obs, "args"))
        self.assertFalse(hasattr(obs, "pid"))


class TestSshServiceStatePolicy(unittest.TestCase):
    """Policy evaluation tests for SSH-004 (SSH Service State)."""

    def test_policy_pass_active_running(self):
        """Case 12: PASS - Service is active and running."""
        self.assertIsNotNone(ServiceStateObservation, "ServiceStateObservation not implemented")
        self.assertIsNotNone(evaluate_ssh_service_state_policy, "evaluate_ssh_service_state_policy not implemented")
        obs = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        finding = evaluate_ssh_service_state_policy(obs)
        self.assertEqual(finding.control_id, "SSH-004")
        self.assertEqual(finding.status, FindingStatus.PASS)
        self.assertIn("active", finding.observed.lower())
        self.assertIn("running", finding.observed.lower())
        self.assertIsNone(finding.remediation)

    def test_policy_fail_inactive_dead(self):
        """Case 13: FAIL - Service is inactive and dead."""
        self.assertIsNotNone(ServiceStateObservation, "ServiceStateObservation not implemented")
        self.assertIsNotNone(evaluate_ssh_service_state_policy, "evaluate_ssh_service_state_policy not implemented")
        obs = ServiceStateObservation(service="sshd", active_state="inactive", sub_state="dead")
        finding = evaluate_ssh_service_state_policy(obs)
        self.assertEqual(finding.control_id, "SSH-004")
        self.assertEqual(finding.status, FindingStatus.FAIL)
        self.assertIn("inactive", finding.observed.lower())
        self.assertIn("dead", finding.observed.lower())
        self.assertIsNotNone(finding.remediation)
        self.assertIn("systemctl enable --now sshd", finding.remediation)

    def test_policy_fail_failed_failed(self):
        """Case 14: FAIL - Service is in failed state."""
        self.assertIsNotNone(ServiceStateObservation, "ServiceStateObservation not implemented")
        self.assertIsNotNone(evaluate_ssh_service_state_policy, "evaluate_ssh_service_state_policy not implemented")
        obs = ServiceStateObservation(service="sshd", active_state="failed", sub_state="failed")
        finding = evaluate_ssh_service_state_policy(obs)
        self.assertEqual(finding.control_id, "SSH-004")
        self.assertEqual(finding.status, FindingStatus.FAIL)
        self.assertIn("failed", finding.observed.lower())
        self.assertIsNotNone(finding.remediation)
        self.assertIn("systemctl enable --now sshd", finding.remediation)

    def test_policy_fail_active_but_not_running(self):
        """Case 15: FAIL - Service is active/failed, activating/start, or deactivating/stop (must NOT pass)."""
        self.assertIsNotNone(ServiceStateObservation, "ServiceStateObservation not implemented")
        self.assertIsNotNone(evaluate_ssh_service_state_policy, "evaluate_ssh_service_state_policy not implemented")
        non_running_states = [
            ("active", "failed"),
            ("activating", "start"),
            ("deactivating", "stop"),
            ("active", "reloading"),
        ]
        for active, sub in non_running_states:
            with self.subTest(active=active, sub=sub):
                obs = ServiceStateObservation(service="sshd", active_state=active, sub_state=sub)
                finding = evaluate_ssh_service_state_policy(obs)
                self.assertEqual(finding.status, FindingStatus.FAIL, f"State {active}/{sub} must not PASS")
                self.assertIsNotNone(finding.remediation)

    def test_policy_unknown_incomplete_observation(self):
        """Case 16: UNKNOWN - Incomplete observation (missing active_state or sub_state)."""
        self.assertIsNotNone(ServiceStateObservation, "ServiceStateObservation not implemented")
        self.assertIsNotNone(evaluate_ssh_service_state_policy, "evaluate_ssh_service_state_policy not implemented")
        cases = [
            (None, "running"),
            ("active", None),
            (None, None),
        ]
        for active, sub in cases:
            with self.subTest(active=active, sub=sub):
                obs = ServiceStateObservation(service="sshd", active_state=active, sub_state=sub)
                finding = evaluate_ssh_service_state_policy(obs)
                self.assertEqual(finding.status, FindingStatus.UNKNOWN)
                self.assertIn("unable to verify", finding.observed.lower())

    def test_policy_unknown_collection_error(self):
        """Case 17: UNKNOWN - Collection error (systemctl failure/unavailable) fails safe."""
        self.assertIsNotNone(ServiceStateObservation, "ServiceStateObservation not implemented")
        self.assertIsNotNone(evaluate_ssh_service_state_policy, "evaluate_ssh_service_state_policy not implemented")
        obs = ServiceStateObservation(
            service="sshd",
            error="systemctl show sshd failed: Failed to connect to bus",
        )
        finding = evaluate_ssh_service_state_policy(obs)
        self.assertEqual(finding.status, FindingStatus.UNKNOWN)
        self.assertIn("unable to verify", finding.observed.lower())
        self.assertIsNotNone(finding.remediation)
        self.assertNotIn("systemctl enable --now", finding.remediation)

    def test_policy_contract_schema_and_orchestration(self):
        """Case 18: Contract - control_id, title, expected, evidence, details, and check_ssh_service wrapper."""
        self.assertIsNotNone(ServiceStateObservation, "ServiceStateObservation not implemented")
        obs = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        if check_ssh_service is not None:
            findings = check_ssh_service(observation=obs)
            self.assertEqual(len(findings), 1)
            f = findings[0]
        else:
            self.assertIsNotNone(evaluate_ssh_service_state_policy, "evaluate_ssh_service_state_policy not implemented")
            f = evaluate_ssh_service_state_policy(obs)
        self.assertEqual(f.control_id, "SSH-004")
        self.assertTrue("ssh" in f.title.lower() and "service" in f.title.lower())
        self.assertTrue(len(f.expected) > 0)
        self.assertTrue(len(f.observed) > 0)
        self.assertTrue(len(f.evidence) > 0)
        self.assertIn("service", f.details)
        self.assertEqual(f.details["service"], "sshd")
        self.assertEqual(f.details["active_state"], "active")
        self.assertEqual(f.details["sub_state"], "running")


class TestSshServiceStatePipelineIntegration(unittest.TestCase):
    """Pipeline and CLI integration tests for SSH-004."""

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
        self.active_running_service = ServiceStateObservation(
            service="sshd",
            active_state="active",
            sub_state="running",
        )
        self.inactive_dead_service = ServiceStateObservation(
            service="sshd",
            active_state="inactive",
            sub_state="dead",
        )
        self.failed_service = ServiceStateObservation(
            service="sshd",
            active_state="failed",
            sub_state="failed",
        )
        self.error_service = ServiceStateObservation(
            service="sshd",
            error="Command 'systemctl' not found. Ensure systemd is available.",
        )

    def test_run_audit_pipeline_executes_8_controls_including_ssh004(self):
        """Full audit pipeline executes exactly 9 controls (AUTH-001..004 + SSH-001..004 + SERVICE-001)."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_metadata,
            ssh_service_observation=self.active_running_service,
        )
        self.assertEqual(len(findings), 17)
        control_ids = [f.control_id for f in findings]
        expected_controls = [
            "AUTH-001", "AUTH-002", "AUTH-003", "AUTH-004",
            "SSH-001", "SSH-002", "SSH-003", "SSH-004", "SERVICE-001",
        ]
        for cid in expected_controls:
            self.assertIn(cid, control_ids)
        self.assertEqual(control_ids.count("SSH-004"), 1)

    def test_run_audit_pipeline_ssh004_pass(self):
        """Full pipeline with active/running sshd yields PASS for SSH-004 and exit code 0."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_metadata,
            ssh_service_observation=self.active_running_service,
        )
        self.assertEqual(len(findings), 17)
        ssh004_findings = [f for f in findings if f.control_id == "SSH-004"]
        self.assertEqual(len(ssh004_findings), 1)
        f = ssh004_findings[0]
        self.assertEqual(f.status, FindingStatus.PASS)
        self.assertIn("active", f.observed.lower())
        self.assertIn("running", f.observed.lower())
        self.assertEqual(determine_exit_code(findings), 0)

    def test_run_audit_pipeline_ssh004_fail_inactive(self):
        """Full pipeline with inactive/dead sshd yields FAIL for SSH-004 and exit code 1."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_metadata,
            ssh_service_observation=self.inactive_dead_service,
        )
        self.assertEqual(len(findings), 17)
        ssh004_findings = [f for f in findings if f.control_id == "SSH-004"]
        self.assertEqual(len(ssh004_findings), 1)
        f = ssh004_findings[0]
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertIn("inactive", f.observed.lower())
        self.assertEqual(determine_exit_code(findings), 1)

    def test_run_audit_pipeline_ssh004_fail_failed_state(self):
        """Full pipeline with failed/failed sshd yields FAIL for SSH-004 and exit code 1."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_metadata,
            ssh_service_observation=self.failed_service,
        )
        self.assertEqual(len(findings), 17)
        ssh004_findings = [f for f in findings if f.control_id == "SSH-004"]
        self.assertEqual(len(ssh004_findings), 1)
        f = ssh004_findings[0]
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertIn("failed", f.observed.lower())
        self.assertEqual(determine_exit_code(findings), 1)

    def test_run_audit_pipeline_ssh004_unknown_systemctl_unavailable(self):
        """systemctl unavailable produces UNKNOWN for SSH-004 and exit code 2 when no control fails."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_metadata,
            ssh_service_observation=self.error_service,
        )
        self.assertEqual(len(findings), 17)
        ssh004_findings = [f for f in findings if f.control_id == "SSH-004"]
        self.assertEqual(len(ssh004_findings), 1)
        f = ssh004_findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertIn("unable to verify", f.observed.lower())
        self.assertEqual(determine_exit_code(findings), 2)

    def test_run_audit_pipeline_fail_takes_precedence_over_ssh004_unknown(self):
        """When another control FAILS and SSH-004 is UNKNOWN, exit code is 1 (FAIL takes precedence)."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content="PermitRootLogin yes\nPasswordAuthentication no\n",
            sshd_metadata_observation=self.compliant_metadata,
            ssh_service_observation=self.error_service,
        )
        self.assertEqual(len(findings), 17)
        ssh001_findings = [f for f in findings if f.control_id == "SSH-001"]
        ssh004_findings = [f for f in findings if f.control_id == "SSH-004"]
        self.assertEqual(ssh001_findings[0].status, FindingStatus.FAIL)
        self.assertEqual(ssh004_findings[0].status, FindingStatus.UNKNOWN)
        self.assertEqual(determine_exit_code(findings), 1)

    def test_cli_human_readable_output_formatting(self):
        """Human-readable formatting displays [FAIL] SSH-004 with remediation and 8-control summary."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_metadata,
            ssh_service_observation=self.inactive_dead_service,
        )
        output = format_human_readable(findings)
        self.assertIn("[FAIL] SSH-004 - SSH service state", output)
        self.assertIn("Remediation: Run 'systemctl enable --now sshd' to start and enable the SSH service.", output)
        self.assertIn("Audit Summary: 17 finding(s)", output)

    def test_cli_json_output_structure_and_no_leak(self):
        """JSON output contains structured SSH-004 finding and no process info leaks."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_metadata,
            ssh_service_observation=self.inactive_dead_service,
        )
        json_output = json.dumps([f.to_dict() for f in findings], indent=2)
        parsed = json.loads(json_output)
        ssh_items = [item for item in parsed if item["control_id"] == "SSH-004"]
        self.assertEqual(len(ssh_items), 1)
        item = ssh_items[0]
        self.assertEqual(item["status"], "FAIL")
        self.assertIn("systemctl enable --now sshd", item["remediation"])
        self.assertIn("active_state", item["details"])
        self.assertIn("sub_state", item["details"])
        self.assertEqual(item["details"]["active_state"], "inactive")
        self.assertEqual(item["details"]["sub_state"], "dead")
        # Ensure raw process attributes are not present in serialized finding
        self.assertNotIn("CompletedProcess", json_output)
        self.assertNotIn("returncode", json_output)
        self.assertNotIn("stdout", json_output)
        self.assertNotIn("stderr", json_output)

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
                ssh_service_observation=self.active_running_service,
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                exit_code = main(["audit"])
            self.assertEqual(exit_code, 0)
            self.assertIn("[PASS] SSH-004", buf.getvalue())

    def test_cli_main_exit_code_one_when_ssh004_fails(self):
        """CLI main() returns exit code 1 when SSH-004 fails."""
        with patch("linsba.cli.run_audit") as mock_run_audit:
            mock_run_audit.return_value = run_audit(**compliant_host(),
                audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
                audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
                prohibited_services=[],
                passwd_content=self.passwd_content,
                shadow_content=self.compliant_shadow,
                sshd_config_content=self.compliant_sshd,
                sshd_metadata_observation=self.compliant_metadata,
                ssh_service_observation=self.inactive_dead_service,
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                exit_code = main(["audit"])
            self.assertEqual(exit_code, 1)
            self.assertIn("[FAIL] SSH-004", buf.getvalue())

    def test_cli_main_exit_code_two_when_ssh004_unknown_and_no_fail(self):
        """CLI main() returns exit code 2 when SSH-004 is UNKNOWN and no control fails."""
        with patch("linsba.cli.run_audit") as mock_run_audit:
            mock_run_audit.return_value = run_audit(**compliant_host(),
                audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
                audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
                prohibited_services=[],
                passwd_content=self.passwd_content,
                shadow_content=self.compliant_shadow,
                sshd_config_content=self.compliant_sshd,
                sshd_metadata_observation=self.compliant_metadata,
                ssh_service_observation=self.error_service,
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                exit_code = main(["audit"])
            self.assertEqual(exit_code, 2)
            self.assertIn("[UNKNOWN] SSH-004", buf.getvalue())

    def test_cli_main_json_flag_output(self):
        """CLI main() with --json outputs valid JSON containing SSH-004."""
        with patch("linsba.cli.run_audit") as mock_run_audit:
            mock_run_audit.return_value = run_audit(**compliant_host(),
                audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
                audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
                prohibited_services=[],
                passwd_content=self.passwd_content,
                shadow_content=self.compliant_shadow,
                sshd_config_content=self.compliant_sshd,
                sshd_metadata_observation=self.compliant_metadata,
                ssh_service_observation=self.active_running_service,
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                exit_code = main(["audit", "--json"])
            self.assertEqual(exit_code, 0)
            parsed = json.loads(buf.getvalue())
            self.assertTrue(any(f["control_id"] == "SSH-004" for f in parsed))

    def test_normal_audit_execution_with_mocked_subprocess(self):
        """Normal audit execution (no injected observation) calls observe_service_state via subprocess."""
        mock_proc = MagicMock()
        mock_proc.error = None
        mock_proc.code = 0
        mock_proc.output = "ActiveState=active\nSubState=running\n"
        mock_proc.stderr = ""
        with patch("linsba.observations.capture_command", return_value=mock_proc) as mock_sub:
            findings = run_audit(**compliant_host(),
                audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
                audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
                prohibited_services=[],
                passwd_content=self.passwd_content,
                shadow_content=self.compliant_shadow,
                sshd_config_content=self.compliant_sshd,
                sshd_metadata_observation=self.compliant_metadata,
            )
            self.assertEqual(len(findings), 17)
            ssh004 = next(f for f in findings if f.control_id == "SSH-004")
            self.assertEqual(ssh004.status, FindingStatus.PASS)
            self.assertIn("active", ssh004.observed.lower())
            self.assertIn("running", ssh004.observed.lower())
            self.assertEqual(determine_exit_code(findings), 0)
            self.assertEqual(mock_sub.call_count, 1)
            for call_item in mock_sub.call_args_list:
                args, _ = call_item
                self.assertIn("systemctl", args[0])
                self.assertIn("show", args[0])
                self.assertIn("sshd", args[0])


if __name__ == "__main__":
    unittest.main()
