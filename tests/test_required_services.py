from tests.host_fixtures import compliant_host
from linsba.observations import ServiceStateObservation
from linsba.observations import ServiceBootObservation
"""Test suite for SERVICE-001: Required Services."""

import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import MagicMock, patch

from linsba.cli import determine_exit_code, format_human_readable, main, run_audit
from linsba.models import FindingStatus
from linsba.observations import FileMetadataObservation, ServiceStateObservation

try:
    from linsba.policies import evaluate_required_services_policy
except ImportError:
    evaluate_required_services_policy = None  # type: ignore

try:
    from linsba.checks import check_required_services
except ImportError:
    check_required_services = None  # type: ignore


class TestRequiredServicesObservationIntegration(unittest.TestCase):
    """Observation layer integration and reuse tests for SERVICE-001."""

    def test_consumes_service_state_observation_model(self):
        """Case 1: Observation integration - Policy consumes standard ServiceStateObservation."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        findings = evaluate_required_services_policy([obs], required_services=["sshd"])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].control_id, "SERVICE-001")
        self.assertEqual(findings[0].status, FindingStatus.PASS)

    def test_observation_error_passed_through_to_finding(self):
        """Case 2: Observation integration - Error context in ServiceStateObservation passes through safely."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs = ServiceStateObservation(
            service="sshd",
            error="service manager unavailable",
        )
        findings = evaluate_required_services_policy([obs], required_services=["sshd"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertIn("service manager unavailable", f.evidence)


class TestRequiredServicesPolicy(unittest.TestCase):
    """Policy evaluation tests for SERVICE-001 (Required Services)."""

    def test_policy_pass_active_running(self):
        """Case 3: PASS - Single required service is active and running."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        findings = evaluate_required_services_policy([obs], required_services=["sshd"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.control_id, "SERVICE-001")
        self.assertEqual(f.status, FindingStatus.PASS)
        self.assertIn("active", f.observed.lower())
        self.assertIn("running", f.observed.lower())
        self.assertIsNone(f.remediation)

    def test_policy_fail_inactive_dead(self):
        """Case 4: FAIL - Required service is inactive and dead."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs = ServiceStateObservation(service="sshd", active_state="inactive", sub_state="dead")
        findings = evaluate_required_services_policy([obs], required_services=["sshd"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.control_id, "SERVICE-001")
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertIn("inactive", f.observed.lower())
        self.assertIn("dead", f.observed.lower())
        self.assertIsNotNone(f.remediation)
        self.assertIn("systemctl enable --now sshd", f.remediation)

    def test_policy_fail_failed_failed(self):
        """Case 5: FAIL - Required service is in failed state."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs = ServiceStateObservation(service="sshd", active_state="failed", sub_state="failed")
        findings = evaluate_required_services_policy([obs], required_services=["sshd"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.control_id, "SERVICE-001")
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertIn("failed", f.observed.lower())
        self.assertIsNotNone(f.remediation)
        self.assertIn("systemctl enable --now sshd", f.remediation)

    def test_policy_fail_active_failed(self):
        """Case 6: FAIL - Required service is active but sub_state is failed (must NOT pass)."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs = ServiceStateObservation(service="sshd", active_state="active", sub_state="failed")
        findings = evaluate_required_services_policy([obs], required_services=["sshd"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertIsNotNone(f.remediation)

    def test_policy_fail_activating_start(self):
        """Case 7: FAIL - Required service is in transitional activating/start state."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs = ServiceStateObservation(service="sshd", active_state="activating", sub_state="start")
        findings = evaluate_required_services_policy([obs], required_services=["sshd"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertIsNotNone(f.remediation)

    def test_policy_fail_deactivating_stop(self):
        """Case 8: FAIL - Required service is in transitional deactivating/stop state."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs = ServiceStateObservation(service="sshd", active_state="deactivating", sub_state="stop")
        findings = evaluate_required_services_policy([obs], required_services=["sshd"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertIsNotNone(f.remediation)

    def test_policy_unknown_collection_error(self):
        """Case 9: UNKNOWN - Collection error (e.g. service manager unavailable) fails safe."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs = ServiceStateObservation(
            service="sshd",
            error="service manager unavailable",
        )
        findings = evaluate_required_services_policy([obs], required_services=["sshd"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertIn("unable to verify", f.observed.lower())
        self.assertIsNotNone(f.remediation)
        self.assertNotIn("systemctl enable --now", f.remediation)

    def test_policy_unknown_missing_active_state(self):
        """Case 10: UNKNOWN - Incomplete observation (missing active_state)."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs = ServiceStateObservation(service="sshd", active_state=None, sub_state="running")
        findings = evaluate_required_services_policy([obs], required_services=["sshd"])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.UNKNOWN)

    def test_policy_unknown_missing_sub_state(self):
        """Case 11: UNKNOWN - Incomplete observation (missing sub_state)."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs = ServiceStateObservation(service="sshd", active_state="active", sub_state=None)
        findings = evaluate_required_services_policy([obs], required_services=["sshd"])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.UNKNOWN)

    def test_policy_unknown_missing_both_states(self):
        """Case 12: UNKNOWN - Incomplete observation (missing both active_state and sub_state)."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs = ServiceStateObservation(service="sshd", active_state=None, sub_state=None)
        findings = evaluate_required_services_policy([obs], required_services=["sshd"])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.UNKNOWN)

    def test_policy_multiple_services_independent_findings(self):
        """Case 13: Multiple required services produce distinct, independent findings."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs_sshd = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        obs_chrony = ServiceStateObservation(service="chronyd", active_state="active", sub_state="running")
        findings = evaluate_required_services_policy(
            [obs_sshd, obs_chrony],
            required_services=["sshd", "chronyd"],
        )
        self.assertEqual(len(findings), 2)
        services = [f.details.get("service") for f in findings]
        self.assertIn("sshd", services)
        self.assertIn("chronyd", services)
        self.assertTrue(all(f.status == FindingStatus.PASS for f in findings))

    def test_policy_one_pass_one_fail(self):
        """Case 14: Multiple required services with mixed statuses (one PASS, one FAIL)."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs_sshd = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        obs_chrony = ServiceStateObservation(service="chronyd", active_state="inactive", sub_state="dead")
        findings = evaluate_required_services_policy(
            [obs_sshd, obs_chrony],
            required_services=["sshd", "chronyd"],
        )
        self.assertEqual(len(findings), 2)
        f_sshd = next(f for f in findings if f.details.get("service") == "sshd")
        f_chrony = next(f for f in findings if f.details.get("service") == "chronyd")
        self.assertEqual(f_sshd.status, FindingStatus.PASS)
        self.assertEqual(f_chrony.status, FindingStatus.FAIL)
        self.assertIn("systemctl enable --now chronyd", f_chrony.remediation)

    def test_policy_one_pass_one_unknown(self):
        """Case 15: Multiple required services with mixed statuses (one PASS, one UNKNOWN)."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs_sshd = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        obs_auditd = ServiceStateObservation(
            service="auditd",
            error="service manager unavailable",
        )
        findings = evaluate_required_services_policy(
            [obs_sshd, obs_auditd],
            required_services=["sshd", "auditd"],
        )
        self.assertEqual(len(findings), 2)
        f_sshd = next(f for f in findings if f.details.get("service") == "sshd")
        f_auditd = next(f for f in findings if f.details.get("service") == "auditd")
        self.assertEqual(f_sshd.status, FindingStatus.PASS)
        self.assertEqual(f_auditd.status, FindingStatus.UNKNOWN)
        self.assertNotIn("systemctl enable --now", f_auditd.remediation)

    def test_policy_unobserved_required_service_yields_unknown(self):
        """Case 16: Required service missing from observation collection yields UNKNOWN."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs_sshd = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        findings = evaluate_required_services_policy(
            [obs_sshd],
            required_services=["sshd", "auditd"],
        )
        self.assertEqual(len(findings), 2)
        f_auditd = next(f for f in findings if f.details.get("service") == "auditd")
        self.assertEqual(f_auditd.status, FindingStatus.UNKNOWN)
        self.assertIn("auditd", f_auditd.evidence)

    def test_policy_empty_required_services_yields_no_findings(self):
        """Case 17: Edge Case - Empty required services list produces empty findings list."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        findings = evaluate_required_services_policy([], required_services=[])
        self.assertEqual(findings, [])

    def test_finding_contract_schema_and_service_name_in_evidence(self):
        """Case 18: Contract - Finding conforms to schema with SERVICE-001 and service name in details/evidence."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        findings = evaluate_required_services_policy([obs], required_services=["sshd"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.control_id, "SERVICE-001")
        self.assertTrue(len(f.title) > 0)
        self.assertIn("sshd", f.title)
        self.assertTrue(len(f.expected) > 0)
        self.assertTrue(len(f.observed) > 0)
        self.assertTrue(len(f.evidence) > 0)
        self.assertIn("sshd", f.evidence)
        self.assertEqual(f.details.get("service"), "sshd")
        self.assertEqual(f.details.get("active_state"), "active")
        self.assertEqual(f.details.get("sub_state"), "running")

    def test_remediation_exists_only_for_known_failures_never_unknown(self):
        """Case 19: Remediation rule - Only known non-running failures suggest starting service."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs_pass = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        obs_fail = ServiceStateObservation(service="sshd", active_state="inactive", sub_state="dead")
        obs_unk = ServiceStateObservation(service="sshd", error="service manager unavailable")

        f_pass = evaluate_required_services_policy([obs_pass], required_services=["sshd"])[0]
        f_fail = evaluate_required_services_policy([obs_fail], required_services=["sshd"])[0]
        f_unk = evaluate_required_services_policy([obs_unk], required_services=["sshd"])[0]

        self.assertIsNone(f_pass.remediation)
        self.assertIsNotNone(f_fail.remediation)
        self.assertIn("systemctl enable --now sshd", f_fail.remediation)
        self.assertIsNotNone(f_unk.remediation)
        self.assertNotIn("systemctl enable --now", f_unk.remediation)

    def test_sanitization_no_raw_subprocess_data_leaks(self):
        """Case 20: Security - No raw CompletedProcess, args, env, or PIDs leak into findings or JSON."""
        self.assertIsNotNone(evaluate_required_services_policy, "evaluate_required_services_policy not implemented")
        obs = ServiceStateObservation(service="sshd", active_state="inactive", sub_state="dead")
        findings = evaluate_required_services_policy([obs], required_services=["sshd"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        finding_dict = f.to_dict()
        serialized = json.dumps(finding_dict)
        for forbidden in ("CompletedProcess", "returncode", "stdout", "stderr", "pid", "args", "env"):
            self.assertNotIn(forbidden, serialized)
            self.assertNotIn(forbidden, f.evidence)
            self.assertNotIn(forbidden, f.observed)


class TestRequiredServicesCheckOrchestration(unittest.TestCase):
    """Orchestration wrapper tests for SERVICE-001 (check_required_services)."""

    def test_check_required_services_wrapper_default_sshd(self):
        """Case 21: Wrapper defaults to required_services=['sshd'] when omitted."""
        self.assertIsNotNone(check_required_services, "check_required_services not implemented")
        obs = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        findings = check_required_services(observations=[obs])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].control_id, "SERVICE-001")
        self.assertEqual(findings[0].status, FindingStatus.PASS)
        self.assertEqual(findings[0].details.get("service"), "sshd")

    def test_check_required_services_custom_services(self):
        """Case 22: Wrapper accepts custom required_services list."""
        self.assertIsNotNone(check_required_services, "check_required_services not implemented")
        obs_sshd = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        obs_chrony = ServiceStateObservation(service="chronyd", active_state="active", sub_state="running")
        findings = check_required_services(
            required_services=["chronyd", "sshd"],
            observations=[obs_sshd, obs_chrony],
        )
        self.assertEqual(len(findings), 2)
        services = [f.details.get("service") for f in findings]
        self.assertEqual(services, ["chronyd", "sshd"])

    def test_check_required_services_normalizes_duplicate_configuration(self):
        """Case 23: Wrapper normalizes duplicate required_services entries in order."""
        self.assertIsNotNone(check_required_services, "check_required_services not implemented")
        obs_sshd = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        obs_chrony = ServiceStateObservation(service="chronyd", active_state="active", sub_state="running")
        findings = check_required_services(
            required_services=["sshd", "chronyd", "sshd"],
            observations=[obs_sshd, obs_chrony],
        )
        self.assertEqual(len(findings), 2)
        observed_services = [f.details.get("service") for f in findings]
        self.assertEqual(observed_services, ["sshd", "chronyd"])

    def test_check_required_services_live_collection_calls_observe_service_state(self):
        """Case 24: When observations is None, wrapper calls observe_service_state for each service."""
        self.assertIsNotNone(check_required_services, "check_required_services not implemented")
        obs_mock_sshd = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        obs_mock_auditd = ServiceStateObservation(service="auditd", active_state="active", sub_state="running")

        def mock_observe(service):
            return obs_mock_sshd if service == "sshd" else obs_mock_auditd

        with patch("linsba.checks.observe_service_state", side_effect=mock_observe) as mock_fn:
            findings = check_required_services(required_services=["sshd", "auditd"])
            self.assertEqual(len(findings), 2)
            self.assertEqual(mock_fn.call_count, 2)
            mock_fn.assert_any_call(service="sshd")
            mock_fn.assert_any_call(service="auditd")
            self.assertTrue(all(f.status == FindingStatus.PASS for f in findings))

    def test_check_required_services_injected_observations_bypasses_live_collection(self):
        """Case 25: When injected observations are provided, observe_service_state is never called."""
        self.assertIsNotNone(check_required_services, "check_required_services not implemented")
        obs_sshd = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        with patch("linsba.checks.observe_service_state") as mock_fn:
            findings = check_required_services(
                required_services=["sshd"],
                observations=[obs_sshd],
            )
            self.assertEqual(len(findings), 1)
            mock_fn.assert_not_called()

    def test_check_required_services_missing_injected_observation_yields_unknown(self):
        """Case 26: Required service missing from injected observations produces UNKNOWN finding."""
        self.assertIsNotNone(check_required_services, "check_required_services not implemented")
        obs_sshd = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        findings = check_required_services(
            required_services=["sshd", "unobserved_daemon"],
            observations=[obs_sshd],
        )
        self.assertEqual(len(findings), 2)
        f_missing = next(f for f in findings if f.details.get("service") == "unobserved_daemon")
        self.assertEqual(f_missing.status, FindingStatus.UNKNOWN)
        self.assertIn("unobserved_daemon", f_missing.evidence)

    def test_check_required_services_preserves_supplied_service_order(self):
        """Case 27: Findings list strictly preserves the order of required_services."""
        self.assertIsNotNone(check_required_services, "check_required_services not implemented")
        obs_sshd = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        obs_chrony = ServiceStateObservation(service="chronyd", active_state="active", sub_state="running")
        obs_auditd = ServiceStateObservation(service="auditd", active_state="active", sub_state="running")
        findings = check_required_services(
            required_services=["chronyd", "auditd", "sshd"],
            observations=[obs_sshd, obs_chrony, obs_auditd],
        )
        self.assertEqual(len(findings), 3)
        self.assertEqual([f.details.get("service") for f in findings], ["chronyd", "auditd", "sshd"])

    def test_check_required_services_duplicate_injected_observations_authoritative(self):
        """Case 28: Duplicate injected observations are collapsed to one authoritative observation per service."""
        self.assertIsNotNone(check_required_services, "check_required_services not implemented")
        obs1 = ServiceStateObservation(service="sshd", active_state="active", sub_state="running")
        obs2 = ServiceStateObservation(service="sshd", active_state="inactive", sub_state="dead")
        findings = check_required_services(
            required_services=["sshd"],
            observations=[obs1, obs2],
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.PASS)

    def test_check_required_services_no_subprocess_data_leaks(self):
        """Case 29: Findings produced through check_required_services contain no raw subprocess data."""
        self.assertIsNotNone(check_required_services, "check_required_services not implemented")
        obs = ServiceStateObservation(service="sshd", active_state="inactive", sub_state="dead")
        findings = check_required_services(required_services=["sshd"], observations=[obs])
        self.assertEqual(len(findings), 1)
        finding_dict = findings[0].to_dict()
        serialized = json.dumps(finding_dict)
        for forbidden in ("CompletedProcess", "returncode", "stdout", "stderr", "pid", "args", "env"):
            self.assertNotIn(forbidden, serialized)
            self.assertNotIn(forbidden, findings[0].evidence)
            self.assertNotIn(forbidden, findings[0].observed)


class TestRequiredServicesPipelineIntegration(unittest.TestCase):
    """Pipeline and CLI integration tests for SERVICE-001 (Required Services)."""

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
            error="service manager unavailable",
        )

    def test_run_audit_pipeline_executes_9_controls_including_service001(self):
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
        self.assertEqual(control_ids.count("SERVICE-001"), 1)

    def test_run_audit_pipeline_service001_pass(self):
        """Full pipeline with active/running sshd yields PASS for SERVICE-001 and exit code 0."""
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
        svc_findings = [f for f in findings if f.control_id == "SERVICE-001"]
        self.assertEqual(len(svc_findings), 1)
        f = svc_findings[0]
        self.assertEqual(f.status, FindingStatus.PASS)
        self.assertIn("active", f.observed.lower())
        self.assertIn("running", f.observed.lower())
        self.assertIsNone(f.remediation)
        self.assertEqual(determine_exit_code(findings), 0)

    def test_run_audit_pipeline_service001_fail_inactive(self):
        """Full pipeline with inactive/dead sshd yields FAIL for SERVICE-001 and exit code 1."""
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
        svc_findings = [f for f in findings if f.control_id == "SERVICE-001"]
        self.assertEqual(len(svc_findings), 1)
        f = svc_findings[0]
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertIn("inactive", f.observed.lower())
        self.assertIn("dead", f.observed.lower())
        self.assertIsNotNone(f.remediation)
        self.assertIn("systemctl enable --now sshd", f.remediation)
        self.assertEqual(determine_exit_code(findings), 1)

    def test_run_audit_pipeline_service001_fail_failed_state(self):
        """Full pipeline with failed/failed sshd yields FAIL for SERVICE-001 and exit code 1."""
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
        svc_findings = [f for f in findings if f.control_id == "SERVICE-001"]
        self.assertEqual(len(svc_findings), 1)
        f = svc_findings[0]
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertIn("failed", f.observed.lower())
        self.assertEqual(determine_exit_code(findings), 1)

    def test_run_audit_pipeline_service001_unknown_collection_error(self):
        """Service observation collection error produces UNKNOWN for SERVICE-001 and exit code 2."""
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
        svc_findings = [f for f in findings if f.control_id == "SERVICE-001"]
        self.assertEqual(len(svc_findings), 1)
        f = svc_findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertIn("unable to verify", f.observed.lower())
        self.assertEqual(determine_exit_code(findings), 2)

    def test_run_audit_pipeline_service001_unknown_unobserved_service(self):
        """Unobserved required service yields UNKNOWN for SERVICE-001 and exit code 2."""
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_metadata,
            ssh_service_observation=self.active_running_service,
            required_services=["sshd", "unobserved_daemon"],
            required_services_observations=[self.active_running_service],
        )
        self.assertEqual(len(findings), 18)
        svc_findings = [f for f in findings if f.control_id == "SERVICE-001"]
        self.assertEqual(len(svc_findings), 2)
        f_missing = next(f for f in svc_findings if f.details.get("service") == "unobserved_daemon")
        self.assertEqual(f_missing.status, FindingStatus.UNKNOWN)
        self.assertIn("unable to verify", f_missing.observed.lower())
        self.assertEqual(determine_exit_code(findings), 2)

    def test_run_audit_pipeline_fail_takes_precedence_over_service001_unknown(self):
        """When another control FAILS and SERVICE-001 is UNKNOWN, exit code is 1 (FAIL takes precedence)."""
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
        svc_findings = [f for f in findings if f.control_id == "SERVICE-001"]
        self.assertEqual(ssh001_findings[0].status, FindingStatus.FAIL)
        self.assertEqual(svc_findings[0].status, FindingStatus.UNKNOWN)
        self.assertEqual(determine_exit_code(findings), 1)

    def test_run_audit_pipeline_custom_multiple_required_services_all_pass(self):
        """Multiple required services configured and all running produce PASS findings and exit code 0."""
        obs_chrony = ServiceStateObservation(service="chronyd", active_state="active", sub_state="running")
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_metadata,
            ssh_service_observation=self.active_running_service,
            required_services=["sshd", "chronyd"],
            required_services_observations=[self.active_running_service, obs_chrony],
        )
        self.assertEqual(len(findings), 18)
        svc_findings = [f for f in findings if f.control_id == "SERVICE-001"]
        self.assertEqual(len(svc_findings), 2)
        self.assertTrue(all(f.status == FindingStatus.PASS for f in svc_findings))
        self.assertEqual(determine_exit_code(findings), 0)

    def test_run_audit_pipeline_custom_multiple_required_services_mixed_fail(self):
        """Multiple required services with one dead produces FAIL and exit code 1."""
        obs_chrony = ServiceStateObservation(service="chronyd", active_state="inactive", sub_state="dead")
        findings = run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            prohibited_services=[],
            passwd_content=self.passwd_content,
            shadow_content=self.compliant_shadow,
            sshd_config_content=self.compliant_sshd,
            sshd_metadata_observation=self.compliant_metadata,
            ssh_service_observation=self.active_running_service,
            required_services=["sshd", "chronyd"],
            required_services_observations=[self.active_running_service, obs_chrony],
        )
        self.assertEqual(len(findings), 18)
        svc_findings = [f for f in findings if f.control_id == "SERVICE-001"]
        self.assertEqual(len(svc_findings), 2)
        sshd_f = next(f for f in svc_findings if f.details.get("service") == "sshd")
        chrony_f = next(f for f in svc_findings if f.details.get("service") == "chronyd")
        self.assertEqual(sshd_f.status, FindingStatus.PASS)
        self.assertEqual(chrony_f.status, FindingStatus.FAIL)
        self.assertIn("systemctl enable --now chronyd", chrony_f.remediation)
        self.assertEqual(determine_exit_code(findings), 1)

    def test_run_audit_pipeline_missing_service_observation_collected_live(self):
        """When required_services has unobserved services and only ssh_service_observation is given,
        missing services (e.g. chronyd) are collected live via observe_service_state."""
        obs_mock_chrony = ServiceStateObservation(
            service="chronyd",
            active_state="active",
            sub_state="running",
        )
        with patch("linsba.cli.observe_service_state", return_value=obs_mock_chrony) as mock_observe:
            findings = run_audit(**compliant_host(),
                audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
                audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
                prohibited_services=[],
                passwd_content=self.passwd_content,
                shadow_content=self.compliant_shadow,
                sshd_config_content=self.compliant_sshd,
                sshd_metadata_observation=self.compliant_metadata,
                ssh_service_observation=self.active_running_service,
                required_services=["sshd", "chronyd"],
                required_services_observations=None,
            )
            # 10 findings: 8 other controls + 2 required services (sshd, chronyd)
            self.assertEqual(len(findings), 18)
            mock_observe.assert_called_once_with(service="chronyd")

            svc_findings = [f for f in findings if f.control_id == "SERVICE-001"]
            self.assertEqual(len(svc_findings), 2)
            sshd_f = next(f for f in svc_findings if f.details.get("service") == "sshd")
            chrony_f = next(f for f in svc_findings if f.details.get("service") == "chronyd")
            self.assertEqual(sshd_f.status, FindingStatus.PASS)
            self.assertEqual(chrony_f.status, FindingStatus.PASS)
            self.assertEqual(determine_exit_code(findings), 0)

    def test_cli_human_readable_output_formatting(self):
        """Human-readable formatting displays [FAIL] SERVICE-001 with remediation and 9-control summary."""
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
        self.assertIn("[FAIL] SERVICE-001 - Required service: sshd", output)
        self.assertIn("Remediation: Run 'systemctl enable --now sshd' to start and enable the required service.", output)
        self.assertIn("Audit Summary: 17 finding(s)", output)

    def test_cli_json_output_structure_and_no_leak(self):
        """JSON output contains structured SERVICE-001 finding and no process info leaks."""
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
        svc_items = [item for item in parsed if item["control_id"] == "SERVICE-001"]
        self.assertEqual(len(svc_items), 1)
        item = svc_items[0]
        self.assertEqual(item["status"], "FAIL")
        self.assertIn("systemctl enable --now sshd", item["remediation"])
        self.assertEqual(item["details"]["service"], "sshd")
        self.assertEqual(item["details"]["active_state"], "inactive")
        self.assertEqual(item["details"]["sub_state"], "dead")
        # Ensure raw process attributes are not present in serialized finding
        for forbidden in ("CompletedProcess", "returncode", "stdout", "stderr", "pid", "args", "env"):
            self.assertNotIn(forbidden, json_output)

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
            self.assertIn("[PASS] SERVICE-001", buf.getvalue())

    def test_cli_main_exit_code_one_when_service001_fails(self):
        """CLI main() returns exit code 1 when SERVICE-001 fails."""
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
            self.assertIn("[FAIL] SERVICE-001", buf.getvalue())

    def test_cli_main_exit_code_two_when_service001_unknown_and_no_fail(self):
        """CLI main() returns exit code 2 when SERVICE-001 is UNKNOWN and no control fails."""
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
            self.assertIn("[UNKNOWN] SERVICE-001", buf.getvalue())

    def test_cli_main_json_flag_output(self):
        """CLI main() with --json outputs valid JSON containing SERVICE-001."""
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
            self.assertTrue(any(f["control_id"] == "SERVICE-001" for f in parsed))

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
            svc001 = next(f for f in findings if f.control_id == "SERVICE-001")
            self.assertEqual(svc001.status, FindingStatus.PASS)
            self.assertIn("active", svc001.observed.lower())
            self.assertIn("running", svc001.observed.lower())
            self.assertEqual(determine_exit_code(findings), 0)
            self.assertEqual(mock_sub.call_count, 1)


if __name__ == "__main__":
    unittest.main()
