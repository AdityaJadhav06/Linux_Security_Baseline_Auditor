"""Distribution-specific SSH units share one authoritative runtime snapshot."""
import contextlib
import io
import unittest
from unittest.mock import patch

from linsba.cli import main, run_audit
from linsba.observations import FileMetadataObservation as F, ServiceStateObservation as S, ServiceBootObservation
from tests.host_fixtures import compliant_host


class TestSshServiceSelection(unittest.TestCase):
    def audit(self,**overrides):
        args=dict(compliant_host(),passwd_content='root:x:0:0::/root:/bin/bash\n',shadow_content='root:!:19000:1:90:7:30::\n',sshd_config_content='PermitRootLogin no\nPasswordAuthentication no\n',sshd_metadata_observation=F('config',0,0,0o600,is_regular=True),prohibited_services=[],audit_daemon_runtime=S('auditd','active','running'),audit_daemon_boot=ServiceBootObservation('auditd','enabled'))
        args.update(overrides)
        return run_audit(**args)

    def test_ubuntu_falls_back_only_from_missing_sshd_and_reuses_ssh(self):
        facts=[S('sshd','inactive','dead',load_state='not-found'),S('ssh','active','running',load_state='loaded')]
        with patch('linsba.cli.observe_service_state',side_effect=facts) as collect,patch('linsba.checks.observe_service_state',side_effect=AssertionError('duplicate query')):
            findings=self.audit()
        self.assertEqual([c.kwargs['service'] for c in collect.call_args_list],['sshd','ssh'])
        for f in findings:
            if f.control_id in ('SSH-004','SERVICE-001'):
                self.assertEqual(f.status.value,'PASS')
                self.assertEqual(f.details['service'],'ssh')

    def test_missing_both_standard_units_is_unknown(self):
        with patch('linsba.cli.observe_service_state',side_effect=[S('sshd','inactive','dead',load_state='not-found'),S('ssh','inactive','dead',load_state='not-found')]):
            findings=self.audit()
        self.assertTrue(all(f.status.value=='UNKNOWN' for f in findings if f.control_id in ('SSH-004','SERVICE-001')))

    def test_explicit_unit_does_not_fall_back(self):
        with patch('linsba.cli.observe_service_state',return_value=S('custom-ssh','active','running',load_state='loaded')) as collect:
            self.audit(ssh_service_name='custom-ssh')
        collect.assert_called_once_with(service='custom-ssh')

    def test_mismatched_injected_unit_cannot_pass(self):
        findings=self.audit(ssh_service_name='ssh',ssh_service_observation=S('unrelated','active','running'))
        self.assertTrue(all(f.status.value=='UNKNOWN' for f in findings if f.control_id in ('SSH-004','SERVICE-001')))

    def test_cli_forwards_unit_option(self):
        with patch('linsba.cli.run_audit',return_value=[]) as audit,contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(['audit','--ssh-service','ssh','--json']),0)
        self.assertEqual(audit.call_args.kwargs['ssh_service_name'],'ssh')
