from tests.host_fixtures import compliant_host
"""SERVICE-003 observation, policy, wrapper and pipeline regressions."""
import json
import subprocess
import unittest
from unittest.mock import Mock, patch

from linsba.checks import check_audit_daemon
from linsba.cli import run_audit, determine_exit_code
from linsba.models import FindingStatus
from linsba.observations import ServiceBootObservation, ServiceStateObservation, observe_service_boot
from linsba.policies import evaluate_audit_daemon_policy


class TestAuditDaemon(unittest.TestCase):
    def test_boot_parser_accepts_known_states(self):
        for state in ('enabled', 'disabled', 'masked', 'enabled-runtime', 'static', 'indirect', 'alias', 'generated', 'not-found'):
            with self.subTest(state=state):
                obs = observe_service_boot(command_output='UnitFileState=' + state)
                self.assertEqual(obs.unit_file_state, state)
                self.assertIsNone(obs.error)

    def test_malformed_and_ambiguous_output_is_unknown(self):
        for output in ('', 'UnitFileState=', 'Other=enabled', 'UnitFileState=alien', 'UnitFileState=enabled\nUnitFileState=disabled'):
            with self.subTest(output=output):
                self.assertIsNotNone(observe_service_boot(command_output=output).error)

    def test_command_is_read_only_and_bounded(self):
        with patch('linsba.observations.capture_command', return_value=Mock(error=None, code=0, output='UnitFileState=enabled')) as run:
            self.assertEqual(observe_service_boot().unit_file_state, 'enabled')
        run.assert_called_once_with(['systemctl', 'show', '--property=UnitFileState', '--', 'auditd'], timeout=5.0, max_output_bytes=16384)

    def test_execution_errors_are_sanitized(self):
        for error in (FileNotFoundError(), PermissionError('PRIVATE'), subprocess.TimeoutExpired(['PRIVATE'], 5)):
            with self.subTest(error=type(error)), patch('linsba.commands.subprocess.Popen', side_effect=error):
                obs = observe_service_boot()
                self.assertIsNotNone(obs.error)
                self.assertNotIn('PRIVATE', obs.error)

    def test_nonzero_command_discards_output(self):
        with patch('linsba.observations.capture_command', return_value=Mock(error=None, code=1, output='UnitFileState=enabled', stderr='PRIVATE')):
            obs = observe_service_boot()
        self.assertIsNone(obs.unit_file_state)
        self.assertNotIn('PRIVATE', obs.error)

    def test_persistent_enabled_and_running_pass(self):
        f = evaluate_audit_daemon_policy(ServiceStateObservation('auditd', 'active', 'running'), ServiceBootObservation('auditd', 'enabled'))
        self.assertEqual(f.status, FindingStatus.PASS)
        self.assertIsNone(f.remediation)

    def test_nonpersistent_states_fail(self):
        for state in ('disabled', 'enabled-runtime', 'masked', 'masked-runtime', 'linked', 'linked-runtime', 'transient'):
            with self.subTest(state=state):
                f = evaluate_audit_daemon_policy(ServiceStateObservation('auditd', 'active', 'running'), ServiceBootObservation('auditd', state))
                self.assertEqual(f.status, FindingStatus.FAIL)

    def test_not_running_fails_when_boot_known(self):
        for active, sub in (('inactive', 'dead'), ('failed', 'failed'), ('activating', 'start'), ('active', 'exited')):
            with self.subTest(active=active, sub=sub):
                f = evaluate_audit_daemon_policy(ServiceStateObservation('auditd', active, sub), ServiceBootObservation('auditd', 'enabled'))
                self.assertEqual(f.status, FindingStatus.FAIL)

    def test_ambiguous_boot_states_are_unknown(self):
        for state in ('static', 'indirect', 'alias', 'generated', 'bad', 'not-found', '', None, 'alien'):
            with self.subTest(state=state):
                f = evaluate_audit_daemon_policy(ServiceStateObservation('auditd', 'active', 'running'), ServiceBootObservation('auditd', state))
                self.assertEqual(f.status, FindingStatus.UNKNOWN)

    def test_incomplete_or_wrong_identity_is_unknown(self):
        for runtime, boot in (
            (ServiceStateObservation('auditd', 'active', None), ServiceBootObservation('auditd', 'enabled')),
            (ServiceStateObservation('sshd', 'active', 'running'), ServiceBootObservation('auditd', 'enabled')),
            (ServiceStateObservation('auditd', 'active', 'running'), ServiceBootObservation('other', 'enabled')),
            (ServiceStateObservation('auditd', error='PRIVATE'), ServiceBootObservation('auditd', 'enabled')),
            (ServiceStateObservation('auditd', 'active', 'running'), ServiceBootObservation('auditd', 'enabled', error='PRIVATE')),
        ):
            with self.subTest(runtime=runtime, boot=boot):
                f = evaluate_audit_daemon_policy(runtime, boot)
                self.assertEqual(f.status, FindingStatus.UNKNOWN)
                self.assertNotIn('PRIVATE', json.dumps(f.to_dict()))

    def test_injection_does_not_collect(self):
        with patch('linsba.checks.observe_service_state') as runtime, patch('linsba.checks.observe_service_boot') as boot:
            f = check_audit_daemon(ServiceStateObservation('auditd', 'active', 'running'), ServiceBootObservation('auditd', 'enabled'))
        runtime.assert_not_called()
        boot.assert_not_called()
        self.assertEqual(f[0].control_id, 'SERVICE-003')

    def test_wrapper_collects_both_when_not_injected(self):
        with patch('linsba.checks.observe_service_state', return_value=ServiceStateObservation('auditd', 'active', 'running')) as runtime, patch('linsba.checks.observe_service_boot', return_value=ServiceBootObservation('auditd', 'enabled')) as boot:
            self.assertEqual(check_audit_daemon()[0].status, FindingStatus.PASS)
        runtime.assert_called_once_with(service='auditd')
        boot.assert_called_once_with(service='auditd')

    def test_pipeline_appends_audit_daemon_and_fail_precedes_unknown(self):
        findings = run_audit(**compliant_host(), passwd_content='root:x:0:0::/root:/bin/bash\n', shadow_content='root:!:19000:1:90:7:30::\n', sshd_config_content='PermitRootLogin yes\n', prohibited_services=[], required_services=[], audit_daemon_runtime=ServiceStateObservation('auditd', error='unavailable'), audit_daemon_boot=ServiceBootObservation('auditd', error='unavailable'))
        self.assertEqual(next(f for f in findings if f.control_id == "SERVICE-003").control_id, 'SERVICE-003')
        self.assertEqual(next(f for f in findings if f.control_id == "SERVICE-003").status, FindingStatus.UNKNOWN)
        self.assertEqual(determine_exit_code(findings), 1)
