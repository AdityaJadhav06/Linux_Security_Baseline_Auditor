"""Test suite for SERVICE-002: Prohibited Services."""

import json
import unittest
from unittest.mock import MagicMock, patch

from linsba.models import FindingStatus
from linsba.observations import ServiceStateObservation

try:
    from linsba.policies import evaluate_prohibited_services_policy
except ImportError:
    evaluate_prohibited_services_policy = None  # type: ignore

try:
    from linsba.checks import check_prohibited_services
except ImportError:
    check_prohibited_services = None  # type: ignore


class TestProhibitedServicesObservationIntegration(unittest.TestCase):
    """Observation layer integration and reuse tests for SERVICE-002."""

    def test_consumes_service_state_observation_model(self):
        """Case 1: Observation integration - Policy consumes standard ServiceStateObservation."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        obs = ServiceStateObservation(service="telnet", active_state="inactive", sub_state="dead")
        findings = evaluate_prohibited_services_policy([obs], prohibited_services=["telnet"])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].control_id, "SERVICE-002")
        self.assertEqual(findings[0].status, FindingStatus.PASS)

    def test_observation_error_passed_through_to_finding(self):
        """Case 2: Observation integration - Error context in ServiceStateObservation passes through safely."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        obs = ServiceStateObservation(
            service="telnet",
            error="service manager unavailable",
        )
        findings = evaluate_prohibited_services_policy([obs], prohibited_services=["telnet"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertIn("service manager unavailable", f.evidence)


class TestProhibitedServicesPolicy(unittest.TestCase):
    """Policy evaluation tests for SERVICE-002 (Prohibited Services)."""

    def test_policy_pass_inactive_dead(self):
        """Case 3: PASS - Prohibited service is inactive and dead."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        obs = ServiceStateObservation(service="telnet", active_state="inactive", sub_state="dead")
        findings = evaluate_prohibited_services_policy([obs], prohibited_services=["telnet"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.control_id, "SERVICE-002")
        self.assertEqual(f.status, FindingStatus.PASS)
        self.assertIn("inactive", f.observed.lower())
        self.assertIsNone(f.remediation)

    def test_policy_pass_failed_failed(self):
        """Case 4: PASS - Prohibited service is in failed/failed state (not running)."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        obs = ServiceStateObservation(service="rsh", active_state="failed", sub_state="failed")
        findings = evaluate_prohibited_services_policy([obs], prohibited_services=["rsh"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.control_id, "SERVICE-002")
        self.assertEqual(f.status, FindingStatus.PASS)
        self.assertIsNone(f.remediation)

    def test_policy_fail_active_running(self):
        """Case 5: FAIL - Prohibited service is active and running."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        obs = ServiceStateObservation(service="telnet", active_state="active", sub_state="running")
        findings = evaluate_prohibited_services_policy([obs], prohibited_services=["telnet"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.control_id, "SERVICE-002")
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertIn("active", f.observed.lower())
        self.assertIsNotNone(f.remediation)
        self.assertIn("systemctl stop telnet", f.remediation)
        self.assertIn("systemctl disable --now telnet", f.remediation)

    def test_policy_fail_active_listening(self):
        """Case 6: FAIL - Prohibited socket/service is active and listening."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        obs = ServiceStateObservation(service="telnet", active_state="active", sub_state="listening")
        findings = evaluate_prohibited_services_policy([obs], prohibited_services=["telnet"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.control_id, "SERVICE-002")
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertIsNotNone(f.remediation)

    def test_policy_fail_activating_start(self):
        """Case 7: FAIL - Prohibited service is activating."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        obs = ServiceStateObservation(service="tftp", active_state="activating", sub_state="start")
        findings = evaluate_prohibited_services_policy([obs], prohibited_services=["tftp"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.control_id, "SERVICE-002")
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertIsNotNone(f.remediation)

    def test_policy_fail_deactivating_stop(self):
        """Case 8: FAIL - Prohibited service is deactivating."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        obs = ServiceStateObservation(service="rlogin", active_state="deactivating", sub_state="stop")
        findings = evaluate_prohibited_services_policy([obs], prohibited_services=["rlogin"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.control_id, "SERVICE-002")
        self.assertEqual(f.status, FindingStatus.FAIL)
        self.assertIsNotNone(f.remediation)

    def test_policy_unknown_observation_error(self):
        """Case 9: UNKNOWN - Error in observation produces UNKNOWN finding without stop remediation."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        obs = ServiceStateObservation(service="telnet", error="timed out after 5.0 seconds")
        findings = evaluate_prohibited_services_policy([obs], prohibited_services=["telnet"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertIn("timed out after 5.0 seconds", f.evidence)
        self.assertNotIn("systemctl stop", f.remediation or "")

    def test_policy_unknown_incomplete_state_missing_active_state(self):
        """Case 10: UNKNOWN - Observation missing ActiveState is incomplete."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        obs = ServiceStateObservation(service="telnet", active_state=None, sub_state="dead")
        findings = evaluate_prohibited_services_policy([obs], prohibited_services=["telnet"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertIn("incomplete", f.observed.lower())

    def test_policy_unknown_incomplete_state_missing_sub_state(self):
        """Case 11: UNKNOWN - Observation missing SubState is incomplete."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        obs = ServiceStateObservation(service="telnet", active_state="inactive", sub_state=None)
        findings = evaluate_prohibited_services_policy([obs], prohibited_services=["telnet"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertIn("incomplete", f.observed.lower())

    def test_policy_unknown_service_not_observed(self):
        """Case 12: UNKNOWN - Prohibited service missing from observations list produces UNKNOWN."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        obs = ServiceStateObservation(service="rsh", active_state="inactive", sub_state="dead")
        findings = evaluate_prohibited_services_policy([obs], prohibited_services=["telnet"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.status, FindingStatus.UNKNOWN)
        self.assertIn("telnet", f.evidence)

    def test_policy_default_prohibited_services_five_services(self):
        """Case 13: Default prohibited_services is ['telnet', 'rsh', 'rlogin', 'ypbind', 'tftp']."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        observations = [
            ServiceStateObservation(service="telnet", active_state="inactive", sub_state="dead"),
            ServiceStateObservation(service="rsh", active_state="inactive", sub_state="dead"),
            ServiceStateObservation(service="rlogin", active_state="inactive", sub_state="dead"),
            ServiceStateObservation(service="ypbind", active_state="inactive", sub_state="dead"),
            ServiceStateObservation(service="tftp", active_state="inactive", sub_state="dead"),
        ]
        findings = evaluate_prohibited_services_policy(observations)
        self.assertEqual(len(findings), 5)
        self.assertTrue(all(f.status == FindingStatus.PASS for f in findings))
        self.assertEqual(
            [f.details.get("service") for f in findings],
            ["telnet", "rsh", "rlogin", "ypbind", "tftp"],
        )

    def test_policy_custom_prohibited_services_list(self):
        """Case 14: Custom prohibited_services list evaluated accurately."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        observations = [
            ServiceStateObservation(service="xinetd", active_state="active", sub_state="running"),
            ServiceStateObservation(service="vsftpd", active_state="inactive", sub_state="dead"),
        ]
        findings = evaluate_prohibited_services_policy(observations, prohibited_services=["xinetd", "vsftpd"])
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].status, FindingStatus.FAIL)
        self.assertEqual(findings[1].status, FindingStatus.PASS)

    def test_policy_empty_prohibited_services_returns_empty_list(self):
        """Case 15: Empty prohibited_services list produces zero findings."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        obs = ServiceStateObservation(service="telnet", active_state="active", sub_state="running")
        findings = evaluate_prohibited_services_policy([obs], prohibited_services=[])
        self.assertEqual(findings, [])

    def test_policy_multiple_services_mixed_results_independent(self):
        """Case 16: Multiple prohibited services yield independent findings without cross-contamination."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        observations = [
            ServiceStateObservation(service="telnet", active_state="active", sub_state="running"),
            ServiceStateObservation(service="rsh", active_state="inactive", sub_state="dead"),
            ServiceStateObservation(service="tftp", error="service manager timeout"),
        ]
        findings = evaluate_prohibited_services_policy(observations, prohibited_services=["telnet", "rsh", "tftp"])
        self.assertEqual(len(findings), 3)
        self.assertEqual(findings[0].status, FindingStatus.FAIL)
        self.assertEqual(findings[1].status, FindingStatus.PASS)
        self.assertEqual(findings[2].status, FindingStatus.UNKNOWN)

    def test_policy_preserves_supplied_prohibited_services_order(self):
        """Case 17: Findings order strictly preserves the order in prohibited_services."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        obs_telnet = ServiceStateObservation(service="telnet", active_state="inactive", sub_state="dead")
        obs_rsh = ServiceStateObservation(service="rsh", active_state="inactive", sub_state="dead")
        obs_tftp = ServiceStateObservation(service="tftp", active_state="inactive", sub_state="dead")
        findings = evaluate_prohibited_services_policy(
            [obs_telnet, obs_rsh, obs_tftp],
            prohibited_services=["tftp", "telnet", "rsh"],
        )
        self.assertEqual([f.details.get("service") for f in findings], ["tftp", "telnet", "rsh"])


class TestProhibitedServicesContractSchema(unittest.TestCase):
    """Schema, details, and security contract tests for SERVICE-002."""

    def test_finding_schema_and_details_contract(self):
        """Case 18: Finding satisfies standard Finding dataclass contract and details structure."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        obs = ServiceStateObservation(service="telnet", active_state="active", sub_state="running")
        findings = evaluate_prohibited_services_policy([obs], prohibited_services=["telnet"])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.control_id, "SERVICE-002")
        self.assertEqual(f.title, "Prohibited service: telnet")
        self.assertTrue(len(f.expected) > 0)
        self.assertTrue(len(f.observed) > 0)
        self.assertTrue(len(f.evidence) > 0)
        self.assertIsNotNone(f.remediation)
        self.assertEqual(f.details.get("service"), "telnet")
        self.assertEqual(f.details.get("active_state"), "active")
        self.assertEqual(f.details.get("sub_state"), "running")

    def test_json_serialization_safe_no_subprocess_leak(self):
        """Case 19: Serialized finding dictionary leaks no internal subprocess or process objects."""
        self.assertIsNotNone(evaluate_prohibited_services_policy, "evaluate_prohibited_services_policy not implemented")
        obs = ServiceStateObservation(service="telnet", active_state="active", sub_state="running")
        findings = evaluate_prohibited_services_policy([obs], prohibited_services=["telnet"])
        d = findings[0].to_dict()
        serialized = json.dumps(d)
        for forbidden in ("CompletedProcess", "returncode", "stdout", "stderr", "pid", "args", "env"):
            self.assertNotIn(forbidden, serialized)
            self.assertNotIn(forbidden, findings[0].evidence)
            self.assertNotIn(forbidden, findings[0].observed)


class TestProhibitedServicesWrapper(unittest.TestCase):
    """Orchestration wrapper tests for check_prohibited_services()."""

    def test_check_prohibited_services_default_services(self):
        """Case 20: Calling check_prohibited_services without arguments defaults to 5 prohibited services."""
        self.assertIsNotNone(check_prohibited_services, "check_prohibited_services not implemented")
        mock_obs = [
            ServiceStateObservation(service=s, active_state="inactive", sub_state="dead")
            for s in ["telnet", "rsh", "rlogin", "ypbind", "tftp"]
        ]
        findings = check_prohibited_services(observations=mock_obs)
        self.assertEqual(len(findings), 5)
        self.assertEqual(
            [f.details.get("service") for f in findings],
            ["telnet", "rsh", "rlogin", "ypbind", "tftp"],
        )
        self.assertTrue(all(f.status == FindingStatus.PASS for f in findings))

    def test_check_prohibited_services_deduplicates_configuration(self):
        """Case 21: Duplicate entries in prohibited_services are deduplicated preserving first occurrence."""
        self.assertIsNotNone(check_prohibited_services, "check_prohibited_services not implemented")
        mock_obs = [
            ServiceStateObservation(service="telnet", active_state="inactive", sub_state="dead"),
            ServiceStateObservation(service="rsh", active_state="inactive", sub_state="dead"),
        ]
        findings = check_prohibited_services(
            prohibited_services=["telnet", "rsh", "telnet", "rsh"],
            observations=mock_obs,
        )
        self.assertEqual(len(findings), 2)
        self.assertEqual([f.details.get("service") for f in findings], ["telnet", "rsh"])

    def test_check_prohibited_services_empty_list_returns_empty(self):
        """Case 22: Empty prohibited_services list returns empty findings list."""
        self.assertIsNotNone(check_prohibited_services, "check_prohibited_services not implemented")
        findings = check_prohibited_services(prohibited_services=[])
        self.assertEqual(findings, [])

    def test_check_prohibited_services_live_collection_calls_observe_service_state(self):
        """Case 23: When observations is None, wrapper calls observe_service_state for each service."""
        self.assertIsNotNone(check_prohibited_services, "check_prohibited_services not implemented")
        obs_telnet = ServiceStateObservation(service="telnet", active_state="inactive", sub_state="dead")
        obs_rsh = ServiceStateObservation(service="rsh", active_state="inactive", sub_state="dead")

        def mock_observe(service):
            return obs_telnet if service == "telnet" else obs_rsh

        with patch("linsba.checks.observe_service_state", side_effect=mock_observe) as mock_fn:
            findings = check_prohibited_services(prohibited_services=["telnet", "rsh"])
            self.assertEqual(len(findings), 2)
            self.assertEqual(mock_fn.call_count, 2)
            mock_fn.assert_any_call(service="telnet")
            mock_fn.assert_any_call(service="rsh")
            self.assertTrue(all(f.status == FindingStatus.PASS for f in findings))

    def test_check_prohibited_services_injected_observations_bypasses_live_collection(self):
        """Case 24: When injected observations are provided, observe_service_state is never called."""
        self.assertIsNotNone(check_prohibited_services, "check_prohibited_services not implemented")
        obs_telnet = ServiceStateObservation(service="telnet", active_state="inactive", sub_state="dead")
        with patch("linsba.checks.observe_service_state") as mock_fn:
            findings = check_prohibited_services(
                prohibited_services=["telnet"],
                observations=[obs_telnet],
            )
            self.assertEqual(len(findings), 1)
            mock_fn.assert_not_called()

    def test_check_prohibited_services_missing_injected_observation_yields_unknown(self):
        """Case 25: Prohibited service missing from injected observations produces UNKNOWN finding."""
        self.assertIsNotNone(check_prohibited_services, "check_prohibited_services not implemented")
        obs_telnet = ServiceStateObservation(service="telnet", active_state="inactive", sub_state="dead")
        findings = check_prohibited_services(
            prohibited_services=["telnet", "unobserved_daemon"],
            observations=[obs_telnet],
        )
        self.assertEqual(len(findings), 2)
        f_missing = next(f for f in findings if f.details.get("service") == "unobserved_daemon")
        self.assertEqual(f_missing.status, FindingStatus.UNKNOWN)
        self.assertIn("unobserved_daemon", f_missing.evidence)

    def test_check_prohibited_services_duplicate_injected_observations_authoritative(self):
        """Case 26: Duplicate injected observations are collapsed to one authoritative observation per service."""
        self.assertIsNotNone(check_prohibited_services, "check_prohibited_services not implemented")
        obs1 = ServiceStateObservation(service="telnet", active_state="inactive", sub_state="dead")
        obs2 = ServiceStateObservation(service="telnet", active_state="active", sub_state="running")
        findings = check_prohibited_services(
            prohibited_services=["telnet"],
            observations=[obs1, obs2],
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.PASS)

    def test_check_prohibited_services_no_subprocess_data_leaks(self):
        """Case 27: Findings produced through check_prohibited_services contain no raw subprocess data."""
        self.assertIsNotNone(check_prohibited_services, "check_prohibited_services not implemented")
        obs = ServiceStateObservation(service="telnet", active_state="active", sub_state="running")
        findings = check_prohibited_services(prohibited_services=["telnet"], observations=[obs])
        self.assertEqual(len(findings), 1)
        finding_dict = findings[0].to_dict()
        serialized = json.dumps(finding_dict)
        for forbidden in ("CompletedProcess", "returncode", "stdout", "stderr", "pid", "args", "env"):
            self.assertNotIn(forbidden, serialized)
            self.assertNotIn(forbidden, findings[0].evidence)
            self.assertNotIn(forbidden, findings[0].observed)


if __name__ == "__main__":
    unittest.main()
