"""SERVICE-002 end-to-end pipeline and CLI regression coverage."""
import contextlib
import io
import json
import unittest
from unittest.mock import patch

from linsba.cli import determine_exit_code, main, run_audit
from linsba.models import FindingStatus
from linsba.observations import FileMetadataObservation, ServiceBootObservation, ServiceStateObservation
from linsba.policies import DEFAULT_PROHIBITED_SERVICES, evaluate_prohibited_services_policy
from tests.host_fixtures import compliant_host


class TestProhibitedServicesPipelineIntegration(unittest.TestCase):
    def audit(self, **kwargs):
        return run_audit(**compliant_host(),
            audit_daemon_runtime=ServiceStateObservation("auditd", "active", "running"),
            audit_daemon_boot=ServiceBootObservation("auditd", "enabled"),
            passwd_content="root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000::/home/user:/bin/bash\n",
            shadow_content="root:!:19000:1:90:7:30::\nuser:!:19000:1:90:7:30::\n",
            sshd_config_content="PermitRootLogin no\nPasswordAuthentication no\n",
            sshd_metadata_observation=FileMetadataObservation(
                source="/etc/ssh/sshd_config", uid=0, gid=0, mode=0o600, is_regular=True),
            ssh_service_observation=ServiceStateObservation(
                service="sshd", active_state="active", sub_state="running"),
            **kwargs,
        )

    def test_default_pipeline_collects_five_and_has_ten_controls(self):
        def inactive(service):
            return ServiceStateObservation(service=service, active_state="inactive", sub_state="dead")
        with patch("linsba.checks.observe_service_state", side_effect=inactive) as observe:
            findings = self.audit()
        self.assertEqual(len(findings), 22)
        self.assertEqual(len({f.control_id for f in findings}), 17)
        self.assertEqual([c.kwargs["service"] for c in observe.call_args_list], list(DEFAULT_PROHIBITED_SERVICES))
        self.assertEqual(determine_exit_code(findings), 0)

    def test_injected_states_and_exit_codes_without_io(self):
        for active, sub, error, status, code in (
            ("inactive", "dead", None, FindingStatus.PASS, 0),
            ("reloading", "reload", None, FindingStatus.FAIL, 1),
            (None, None, "unavailable", FindingStatus.UNKNOWN, 2),
        ):
            with self.subTest(active=active), patch("linsba.checks.observe_service_state") as observe:
                findings = self.audit(prohibited_services=["telnet"], prohibited_services_observations=[
                    ServiceStateObservation(service="telnet", active_state=active, sub_state=sub, error=error)])
                observe.assert_not_called()
                self.assertEqual(findings[-9].status, status)
                self.assertEqual(determine_exit_code(findings), code)
                with patch("linsba.cli.run_audit", return_value=findings), contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(main(["audit", "--json"]), code)
                self.assertEqual(json.loads(output.getvalue())[-9]["status"], status.value)

    def test_fail_precedes_unknown_and_configuration_deduplicates(self):
        findings = self.audit(prohibited_services=["telnet", "rsh", "telnet"], prohibited_services_observations=[
            ServiceStateObservation(service="telnet", active_state="active", sub_state="running")])
        self.assertEqual([f.status for f in findings[-10:-8]], [FindingStatus.FAIL, FindingStatus.UNKNOWN])
        self.assertEqual(determine_exit_code(findings), 1)

    def test_empty_configuration_does_not_collect(self):
        with patch("linsba.checks.observe_service_state") as observe:
            findings = self.audit(prohibited_services=[])
        observe.assert_not_called()
        self.assertEqual(len(findings), 17)

    def test_empty_injected_observations_do_not_fall_back_to_live(self):
        with patch("linsba.checks.observe_service_state") as observe:
            findings = self.audit(prohibited_services_observations=[])
        observe.assert_not_called()
        self.assertTrue(all(f.status == FindingStatus.UNKNOWN for f in findings[-13:-8]))

    def test_unrecognized_and_empty_properties_are_unknown(self):
        for active, sub in (("unexpected", "dead"), ("", "dead"), ("inactive", "")):
            with self.subTest(active=active, sub=sub):
                finding = evaluate_prohibited_services_policy([
                    ServiceStateObservation(service="telnet", active_state=active, sub_state=sub)
                ], ["telnet"])[0]
                self.assertEqual(finding.status, FindingStatus.UNKNOWN)
                self.assertNotIn("systemctl", finding.remediation)


if __name__ == "__main__":
    unittest.main()
