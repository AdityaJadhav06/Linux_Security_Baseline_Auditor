"""Reproduce security-review failures using complete reports and real child output."""
import json
import os
import platform
import tempfile
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from linsba.commands import capture_command, CommandCapture
from linsba.cli import run_audit
from linsba.models import FindingStatus as S
from linsba.observations import (FileMetadataObservation as F, ServiceStateObservation,
                                 ServiceBootObservation, observe_file_metadata, observe_service_state,
                                 observe_service_boot, observe_sshd_config)
from linsba.policies import (evaluate_ssh_config_permissions_policy,
                             evaluate_ssh_root_login_policy, evaluate_ssh_password_auth_policy)
from tests.host_fixtures import compliant_host


class TestSshEvidence(unittest.TestCase):
    def test_nonregular_or_unknown_type_never_passes(self):
        for regular,directory,expected in ((True,False,S.PASS),(False,True,S.FAIL),(False,False,S.FAIL),(None,None,S.UNKNOWN)):
            with self.subTest(regular=regular,directory=directory):
                f=evaluate_ssh_config_permissions_policy(F('config',0,0,0o600,is_regular=regular,is_directory=directory))
                self.assertEqual(f.status,expected)

    def test_symlink_and_error_take_precedence_over_type(self):
        for obs in (F('config',0,0,0o600,is_symlink=True,is_regular=False),F('config',is_regular=False,error='unreadable')):
            self.assertEqual(evaluate_ssh_config_permissions_policy(obs).status,S.UNKNOWN)

    def test_ssh_permission_mask_rejects_execute_and_special_bits(self):
        for mode in range(0o10000):
            expected=S.FAIL if mode & ~0o644 else S.PASS
            self.assertEqual(evaluate_ssh_config_permissions_policy(F('config',0,0,mode,is_regular=True)).status,expected,oct(mode))

    def test_match_cannot_prove_global_authentication(self):
        for match in ('Match User alice','mAtCh Group admins','Match All'):
            with self.subTest(match=match):
                obs=observe_sshd_config(sshd_config_content=match+'\nPasswordAuthentication no\nPermitRootLogin no\n')
                self.assertEqual(evaluate_ssh_root_login_policy(obs).status,S.UNKNOWN)
                self.assertEqual(evaluate_ssh_password_auth_policy(obs).status,S.UNKNOWN)
                self.assertIsNone(obs.password_authentication)

    def test_late_conditional_override_is_not_skipped(self):
        obs=observe_sshd_config(sshd_config_content='PermitRootLogin no\nPasswordAuthentication no\nMatch User alice\nPasswordAuthentication yes\n')
        self.assertEqual(evaluate_ssh_password_auth_policy(obs).status,S.UNKNOWN)
        self.assertEqual(evaluate_ssh_root_login_policy(obs).status,S.PASS)

    def test_include_anywhere_makes_scope_unresolved_without_following_it(self):
        globals='PermitRootLogin no\nPasswordAuthentication no\n'
        for text in ('Include PRIVATE\n'+globals,globals+'Include PRIVATE\n',globals+'Match User alice\nInclude PRIVATE\n'):
            with self.subTest(text=text),patch('builtins.open',side_effect=AssertionError('unexpected include read')):
                obs=observe_sshd_config(sshd_config_content=text)
                for evaluate in (evaluate_ssh_root_login_policy,evaluate_ssh_password_auth_policy):
                    f=evaluate(obs)
                    self.assertEqual(f.status,S.UNKNOWN)
                    self.assertNotIn('PRIVATE',json.dumps(f.to_dict()))

    def test_comments_and_unrelated_match_settings_do_not_invalidate_known_globals(self):
        obs=observe_sshd_config(sshd_config_content='# Include PRIVATE\nPermitRootLogin no\nPasswordAuthentication no\nMatch User alice\nX11Forwarding no\n')
        self.assertEqual(evaluate_ssh_password_auth_policy(obs).status,S.PASS)
        self.assertEqual(evaluate_ssh_root_login_policy(obs).status,S.PASS)

    def test_missing_match_criteria_is_unknown(self):
        obs=observe_sshd_config(sshd_config_content='PermitRootLogin no\nPasswordAuthentication no\nMatch\n')
        self.assertTrue(obs.is_malformed)
        self.assertEqual(evaluate_ssh_password_auth_policy(obs).status,S.UNKNOWN)


class TestBoundedCommandCapture(unittest.TestCase):
    def query(self,code,**kwargs):
        return capture_command([sys.executable,'-I','-c',code],**kwargs)

    def test_success_and_nonzero_are_distinct_from_collection_errors(self):
        for code in (0,7):
            with self.subTest(code=code):
                result=self.query(f"print('fact');raise SystemExit({code})")
                self.assertEqual(result.code,code)
                self.assertEqual(result.output.strip(),'fact')
                self.assertIsNone(result.error)

    def test_exact_byte_budget_is_accepted(self):
        result=self.query("import os;os.write(1,b'x'*1024)",max_output_bytes=1024)
        self.assertIsNone(result.error)
        self.assertEqual(len(result.output),1024)

    def test_one_byte_over_budget_discards_output(self):
        result=self.query("import os;os.write(1,b'x'*1025)",max_output_bytes=1024)
        self.assertEqual(result.error,'output-limit')
        self.assertEqual(result.output,'')
        self.assertIsNone(result.code)

    def test_continuous_output_is_stopped_while_reading(self):
        start=time.monotonic()
        result=self.query("import os\nwhile True: os.write(1,b'x'*65536)",max_output_bytes=65536,timeout=5)
        self.assertEqual(result.error,'output-limit')
        self.assertEqual(result.output,'')
        self.assertLess(time.monotonic()-start,7)

    def test_stderr_is_discarded_and_cannot_fill_a_pipe(self):
        result=self.query("import os;os.write(2,b'PRIVATE'*100000);print('fact')",max_output_bytes=100)
        self.assertIsNone(result.error)
        self.assertEqual(result.output.strip(),'fact')
        self.assertNotIn('PRIVATE',repr(result))

    def test_invalid_utf8_is_sanitized(self):
        result=self.query("import os;os.write(1,b'PRIVATE\\xff')")
        self.assertEqual(result.error,'decode')
        self.assertEqual(result.output,'')
        self.assertNotIn('PRIVATE',repr(result))

    def test_timeout_does_not_hang(self):
        start=time.monotonic()
        result=self.query('import time;time.sleep(60)',timeout=0.25)
        self.assertEqual(result.error,'timeout')
        self.assertLess(time.monotonic()-start,4)

    def test_missing_command_does_not_expose_diagnostics(self):
        with patch('linsba.commands.subprocess.Popen',side_effect=FileNotFoundError('PRIVATE')):
            result=capture_command(['missing'])
        self.assertEqual(result.error,'missing')
        self.assertNotIn('PRIVATE',repr(result))

    def test_unicode_exception_and_real_decode_failure_reach_both_observers_safely(self):
        for observe in (observe_service_state,observe_service_boot):
            with self.subTest(observe=observe.__name__):
                with patch('linsba.commands.subprocess.Popen',side_effect=UnicodeDecodeError('utf8',b'\xff',0,1,'PRIVATE')):
                    obs=observe()
                    self.assertIsNotNone(obs.error)
                    self.assertNotIn('PRIVATE',repr(obs))
                with patch('linsba.observations.capture_command',return_value=self.query("import os;os.write(1,b'\\xff')")):
                    self.assertIn('decoded',observe().error)

    def test_output_limit_reaches_both_observers_as_unknown_evidence(self):
        for observe in (observe_service_state,observe_service_boot):
            with self.subTest(observe=observe.__name__),patch('linsba.observations.capture_command',return_value=CommandCapture(error='output-limit')):
                self.assertIn('output limit',observe().error)


class TestSingleServiceSnapshot(unittest.TestCase):
    def audit(self,**extra):
        kwargs=dict(compliant_host(),passwd_content='root:x:0:0::/root:/bin/bash\n',shadow_content='root:!:19000:1:90:7:30::\n',sshd_config_content='PermitRootLogin no\nPasswordAuthentication no\n',sshd_metadata_observation=F('config',0,0,0o600,is_regular=True),prohibited_services=[],audit_daemon_runtime=ServiceStateObservation('auditd','active','running'),audit_daemon_boot=ServiceBootObservation('auditd','enabled'))
        kwargs.update(extra)
        return run_audit(**kwargs)

    def test_live_snapshot_is_shared_and_not_requeried(self):
        first=ServiceStateObservation('sshd','active','running')
        second=ServiceStateObservation('sshd','inactive','dead')
        with patch('linsba.cli.observe_service_state',side_effect=[first,second]) as collect, patch('linsba.checks.observe_service_state',side_effect=AssertionError('duplicate query')):
            findings=self.audit()
        collect.assert_called_once_with(service='sshd')
        self.assertEqual([f.status for f in findings if f.control_id in ('SSH-004','SERVICE-001')],[S.PASS,S.PASS])

    def test_injected_required_snapshot_is_reused_without_commands(self):
        with patch('linsba.cli.observe_service_state',side_effect=AssertionError('unexpected query')),patch('linsba.checks.observe_service_state',side_effect=AssertionError('unexpected query')):
            findings=self.audit(required_services_observations=[ServiceStateObservation('sshd','active','running')])
        self.assertTrue(all(f.status==S.PASS for f in findings if f.control_id in ('SSH-004','SERVICE-001')))


@unittest.skipUnless(platform.system() == "Linux", "Linux file-type evidence")
class TestLiveSshFileTypes(unittest.TestCase):
    def test_live_directory_and_fifo_cannot_pass_metadata_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            fifo=os.path.join(directory,"sshd_config_fifo")
            os.mkfifo(fifo,0o600)
            for path in (directory,fifo):
                with self.subTest(path=path):
                    obs=observe_file_metadata(path)
                    self.assertIs(obs.is_regular,False)
                    self.assertEqual(evaluate_ssh_config_permissions_policy(obs).status,S.FAIL)

    def test_fifo_configuration_read_returns_unknown_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            fifo=os.path.join(directory,"config_fifo")
            os.mkfifo(fifo,0o600)
            script="from linsba.observations import observe_sshd_config; import sys; assert observe_sshd_config(sshd_config_path=sys.argv[1]).error"
            result=subprocess.run([sys.executable,'-c',script,fifo],capture_output=True,text=True,timeout=5,check=False)
            self.assertEqual(result.returncode,0,result.stderr)
