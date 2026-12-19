"""Evidence boundaries and policy regressions for the last six MVP controls."""
import contextlib
import io
import json
import os
import platform
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from linsba.cli import determine_exit_code, main, run_audit
from linsba.host_checks import check_firewall, check_mac, check_system_files, check_temp_directories
from linsba.host_observations import (FirewallObservation, MacObservation, observe_firewalls,
                                      observe_mac, parse_apparmor, parse_firewall_state)
from linsba.host_policies import (evaluate_firewall_policy, evaluate_mac_policy,
                                  evaluate_system_file_policy, evaluate_temp_directory_policy)
from linsba.models import FindingStatus as S
from linsba.observations import FileMetadataObservation as F, ServiceStateObservation, ServiceBootObservation, observe_file_metadata
from tests.host_fixtures import compliant_host


class TestFirewall(unittest.TestCase):
    def setUp(self):
        daemon=patch('linsba.host_observations.observe_service_state', return_value=ServiceStateObservation('firewalld',error='unavailable'))
        daemon.start()
        self.addCleanup(daemon.stop)

    def test_inactive_firewalld_does_not_wait_for_dbus(self):
        with patch('linsba.host_observations.platform.system',return_value='Linux'), patch('linsba.host_observations.observe_service_state',return_value=ServiceStateObservation('firewalld','inactive','dead',load_state='loaded')), patch('linsba.host_observations.capture_command',side_effect=[Mock(error='missing'),Mock(error=None,code=0,output='b false'),Mock(error=None,code=0,output='{"nftables":[]}')]) as capture:
            self.assertEqual(evaluate_firewall_policy(observe_firewalls()).status,S.FAIL)
        self.assertFalse(any(c.args[0][0]=='firewall-cmd' for c in capture.call_args_list))

    def test_inactive_unit_does_not_hide_a_manually_running_daemon(self):
        outputs=[Mock(error='missing'),Mock(error=None,code=0,output='b true'),Mock(error=None,code=0,output='running'),Mock(error=None,code=0,output='{"nftables":[]}')]
        with patch('linsba.host_observations.platform.system',return_value='Linux'),patch('linsba.host_observations.observe_service_state',return_value=ServiceStateObservation('firewalld','inactive','dead',load_state='loaded')),patch('linsba.host_observations.capture_command',side_effect=outputs) as capture:
            self.assertEqual(evaluate_firewall_policy(observe_firewalls()).status,S.PASS)
        self.assertTrue(any(c.args[0][0]=='firewall-cmd' for c in capture.call_args_list))

    def test_absent_unit_is_not_mistaken_for_available_firewalld(self):
        with patch('linsba.host_observations.platform.system',return_value='Linux'),patch('linsba.host_observations.observe_service_state',return_value=ServiceStateObservation('firewalld','inactive','dead',load_state='not-found')),patch('linsba.host_observations.capture_command',return_value=Mock(error='missing')):
            self.assertEqual(evaluate_firewall_policy(observe_firewalls()).status,S.UNKNOWN)

    def test_ufw_parsing(self):
        for text, active in (('Status: active\nRules PRIVATE', True), ('Status: inactive\n', False)):
            with self.subTest(text=text):
                obs = parse_firewall_state('ufw', text)
                self.assertIs(obs.active, active)
                self.assertNotIn('PRIVATE', repr(obs))

    def test_firewalld_nonzero_inactive_status_is_not_error(self):
        self.assertIs(parse_firewall_state('firewalld', 'not running\n', 252).active, False)
        self.assertIs(parse_firewall_state('firewalld', 'running\n', 0).active, True)
        self.assertIsNotNone(parse_firewall_state('firewalld', 'running\n', 1).error)

    def test_firewalld_not_running_without_stdout_is_known_inactive(self):
        self.assertIs(parse_firewall_state('firewalld', '', 252).active, False)
        self.assertIsNotNone(parse_firewall_state('firewalld', 'running', 252).error)

    def test_nft_requires_hooked_input_filter_chain(self):
        for entries, active in (([], False), ([{'table': {'family': 'inet', 'name': 'PRIVATE'}}], False),
                ([{'chain': {'family': 'inet', 'table':'filter', 'name':'input', 'type': 'filter', 'hook': 'input', 'policy':'drop'}}], True),
                ([{'chain': {'family': 'inet', 'type': 'filter', 'hook': 'output'}}], False),
                ([{'chain': {'family': 'inet', 'type': 'nat', 'hook': 'input'}}], False)):
            with self.subTest(entries=entries):
                obs = parse_firewall_state('nftables', json.dumps({'nftables': entries}))
                self.assertIs(obs.active, active)
                self.assertNotIn('PRIVATE', repr(obs))

    def test_empty_accept_chain_left_by_disabled_firewall_does_not_pass(self):
        chain={'chain':{'family':'inet','table':'filter','name':'input','type':'filter','hook':'input','policy':'accept'}}
        self.assertIs(parse_firewall_state('nftables',json.dumps({'nftables':[chain]})).active,False)
        rule={'rule':{'family':'inet','table':'filter','chain':'input','expr':[{'accept':None}]}}
        self.assertIs(parse_firewall_state('nftables',json.dumps({'nftables':[chain,rule]})).active,False)
        unrelated={'rule':{'family':'inet','table':'filter','chain':'output','expr':[{'accept':None}]}}
        self.assertIs(parse_firewall_state('nftables',json.dumps({'nftables':[chain,unrelated]})).active,False)
        empty={'chain':{'family':'inet','table':'filter','name':'empty'}}
        jump={'rule':{'family':'inet','table':'filter','chain':'input','expr':[{'counter':{}},{'jump':{'target':'empty'}}]}}
        self.assertIs(parse_firewall_state('nftables',json.dumps({'nftables':[chain,empty,jump]})).active,False)
        terminal={'rule':{'family':'inet','table':'filter','chain':'empty','expr':[{'drop':None}]}}
        self.assertIs(parse_firewall_state('nftables',json.dumps({'nftables':[chain,empty,jump,terminal]})).active,True)

    def test_invalid_output_and_nonzero_queries_do_not_pass(self):
        for backend in ('ufw', 'firewalld', 'nftables'):
            for text in ('', 'PRIVATE', '{}', 'null', '{"nftables":null}', '{"nftables":[{"chain":null}]}'):
                with self.subTest(backend=backend, text=text):
                    obs = parse_firewall_state(backend, text)
                    self.assertIsNone(obs.active)
                    self.assertIsNotNone(obs.error)
                    self.assertNotIn('PRIVATE', repr(obs))

    def test_one_verified_active_backend_passes_despite_other_errors(self):
        f = evaluate_firewall_policy([FirewallObservation('ufw', True), FirewallObservation('nftables', error='PRIVATE')])
        self.assertEqual(f.status, S.PASS)
        self.assertIsNone(f.remediation)
        self.assertNotIn('PRIVATE', json.dumps(f.to_dict()))

    def test_no_active_requires_complete_supported_inventory(self):
        for observations, expected in (([], S.UNKNOWN), ([FirewallObservation('ufw', False)], S.UNKNOWN),
                ([FirewallObservation(b, False) for b in ('ufw', 'firewalld', 'nftables')], S.FAIL),
                ([FirewallObservation(b, available=False) for b in ('ufw', 'firewalld', 'nftables')], S.UNKNOWN),
                ([FirewallObservation('ufw', False), FirewallObservation('firewalld', available=False), FirewallObservation('nftables', available=False)], S.FAIL)):
            with self.subTest(observations=observations):
                self.assertEqual(evaluate_firewall_policy(observations).status, expected)

    def test_error_cannot_be_overridden_by_active_flag(self):
        self.assertEqual(evaluate_firewall_policy([FirewallObservation('ufw', True, error='failure')]).status, S.UNKNOWN)

    def test_duplicate_first_observation_is_authoritative(self):
        self.assertEqual(evaluate_firewall_policy([FirewallObservation('ufw', error='failure'), FirewallObservation('ufw', True)]).status, S.UNKNOWN)

    def test_collection_uses_only_bounded_status_commands(self):
        outputs = [Mock(error=None, code=0, output='Status: inactive'), Mock(error=None, code=252, output='not running'), Mock(error=None, code=0, output='{"nftables":[]}')]
        with patch('linsba.host_observations.platform.system', return_value='Linux'), patch('linsba.host_observations.capture_command', side_effect=outputs) as run:
            self.assertEqual(evaluate_firewall_policy(observe_firewalls()).status, S.FAIL)
        self.assertEqual([c.args[0] for c in run.call_args_list], [['ufw', 'status'], ['firewall-cmd', '--state'], ['nft', '--json', 'list', 'ruleset']])
        self.assertTrue(all(c.kwargs['env']['LC_ALL'] == 'C' for c in run.call_args_list))

    def test_missing_tools_and_execution_errors_are_sanitized(self):
        for error in (FileNotFoundError('PRIVATE'), PermissionError('PRIVATE'), subprocess.TimeoutExpired('PRIVATE', 5)):
            with self.subTest(error=error), patch('linsba.host_observations.platform.system', return_value='Linux'), patch('linsba.commands.subprocess.Popen', side_effect=error):
                observations = observe_firewalls()
                self.assertNotIn('PRIVATE', repr(observations))
                self.assertEqual(evaluate_firewall_policy(observations).status, S.UNKNOWN)


class TestMac(unittest.TestCase):
    def test_selinux_and_apparmor_are_alternatives(self):
        for backend in ('selinux', 'apparmor'):
            with self.subTest(backend=backend):
                for enforcing in (False, True):
                    self.assertEqual(evaluate_mac_policy([MacObservation(backend, True, True)], enforcing).status, S.PASS)

    def test_permissive_enabled_but_not_enforcing(self):
        facts = [MacObservation('selinux', True, False), MacObservation('apparmor', False, False)]
        self.assertEqual(evaluate_mac_policy(facts).status, S.PASS)
        self.assertEqual(evaluate_mac_policy(facts, True).status, S.FAIL)

    def test_disabled_both_fail_and_unknown_does_not_pass(self):
        for facts, expected in (([], S.UNKNOWN), ([MacObservation('selinux', False, False)], S.UNKNOWN),
                ([MacObservation(b, False, False) for b in ('selinux', 'apparmor')], S.FAIL),
                ([MacObservation('selinux', True, True, error='PRIVATE')], S.UNKNOWN)):
            with self.subTest(facts=facts):
                for enforcing in (False, True):
                    f = evaluate_mac_policy(facts, enforcing)
                    self.assertEqual(f.status, expected)
                    self.assertNotIn('PRIVATE', json.dumps(f.to_dict()))

    def test_profile_modes_and_counts(self):
        for profiles, enforcing in (('', False), ('PRIVATE (enforce)\n', True), ('PRIVATE (kill)\n', True),
                ('PRIVATE (complain)\n', False), ('PRIVATE (enforce)\nother (complain)\n', False), ('PRIVATE (unconfined)\n', False)):
            with self.subTest(profiles=profiles):
                obs = parse_apparmor('Y', profiles)
                self.assertTrue(obs.enabled)
                self.assertIs(obs.enforcing, enforcing)
                self.assertNotIn('PRIVATE', repr(obs))

    def test_unreadable_or_malformed_profiles_remain_unknown(self):
        for enabled, profiles in (('alien', ''), ('Y', None), ('Y', 'PRIVATE malformed')):
            with self.subTest(enabled=enabled, profiles=profiles):
                self.assertIsNotNone(parse_apparmor(enabled, profiles).error)

    def test_sysfs_runtime_observation(self):
        facts = {'/sys/kernel/security/lsm': ('capability,selinux', None), '/sys/fs/selinux/enforce': ('1', None),
                 '/sys/module/apparmor/parameters/enabled': (None, 'missing')}
        with patch('linsba.host_observations.platform.system', return_value='Linux'), patch('linsba.host_observations._read_fact', side_effect=lambda p: facts[p]):
            se, aa = observe_mac()
        self.assertTrue(se.enforcing)
        self.assertFalse(aa.enabled)

    def test_missing_securityfs_cannot_establish_disabled(self):
        with patch('linsba.host_observations.platform.system', return_value='Linux'), patch('linsba.host_observations._read_fact', return_value=(None, 'missing')):
            facts = observe_mac()
        self.assertEqual(evaluate_mac_policy(facts).status, S.UNKNOWN)

    def test_non_linux_is_unknown_without_commands(self):
        with patch('linsba.host_observations.platform.system', return_value='Windows'), patch('linsba.host_observations.capture_command') as run:
            self.assertEqual(evaluate_mac_policy(observe_mac()).status, S.UNKNOWN)
            self.assertEqual(evaluate_firewall_policy(observe_firewalls()).status, S.UNKNOWN)
        run.assert_not_called()


class TestFilePolicies(unittest.TestCase):
    def test_passwd_permission_bitmask_all_modes(self):
        for mode in range(0o10000):
            expected = S.PASS if mode & ~0o644 == 0 else S.FAIL
            self.assertEqual(evaluate_system_file_policy(F('/etc/passwd', 0, 0, mode, is_regular=True)).status, expected, oct(mode))

    def test_shadow_permission_bitmask_all_modes(self):
        for mode in range(0o10000):
            expected = S.PASS if mode & ~0o640 == 0 else S.FAIL
            self.assertEqual(evaluate_system_file_policy(F('/etc/shadow', 0, 42, mode, is_regular=True), True, 42).status, expected, oct(mode))

    def test_ownership_and_dynamic_shadow_group(self):
        for uid, gid, shadow, resolved, expected in ((1, 0, False, None, S.FAIL), (0, 1, False, None, S.FAIL),
                (0, 42, True, 42, S.PASS), (0, 43, True, 42, S.FAIL), (0, 42, True, None, S.UNKNOWN), (0, 0, True, None, S.PASS)):
            with self.subTest(uid=uid, gid=gid, shadow=shadow):
                self.assertEqual(evaluate_system_file_policy(F('file', uid, gid, 0o600, is_regular=True), shadow, resolved).status, expected)

    def test_metadata_errors_symlinks_and_wrong_types_are_unknown(self):
        for obs in (F('file', error='PRIVATE', is_regular=True), F('file', 0, 0, 0o600, is_symlink=True, is_regular=True),
                    F('file', 0, 0, 0o600, is_directory=True), F('file', 0, 0, None, is_regular=True)):
            with self.subTest(obs=obs):
                f = evaluate_system_file_policy(obs)
                self.assertEqual(f.status, S.UNKNOWN)
                self.assertNotIn('PRIVATE', json.dumps(f.to_dict()))

    def test_temp_sticky_and_root_owner(self):
        for mode, uid, expected in ((0o1777, 0, S.PASS), (0o1700, 0, S.PASS), (0o777, 0, S.FAIL), (0o1777, 1000, S.FAIL)):
            with self.subTest(mode=mode, uid=uid):
                f = evaluate_temp_directory_policy([F('/tmp', uid, 0, mode, is_directory=True)], ['/tmp'])[0]
                self.assertEqual(f.status, expected)

    def test_temp_missing_symlink_wrong_type_and_deduplication(self):
        for facts in ([], [F('/tmp', error='unreadable', is_regular=True)], [F('/tmp', 0, 0, 0o1777, is_symlink=True, is_directory=True)], [F('/tmp', 0, 0, 0o1777, is_regular=True)]):
            with self.subTest(facts=facts):
                findings = evaluate_temp_directory_policy(facts, ['/tmp', '/tmp', '/var/tmp'])
                self.assertEqual(len(findings), 2)
                self.assertTrue(all(f.status == S.UNKNOWN for f in findings))

    @unittest.skipUnless(platform.system() == 'Linux', 'Linux filesystem metadata')
    def test_live_metadata_only_retains_type_and_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            file = os.path.join(directory, 'file')
            with open(file, 'w') as stream:
                stream.write('PRIVATE')
            f, d = observe_file_metadata(file), observe_file_metadata(directory)
            self.assertTrue(f.is_regular)
            self.assertFalse(f.is_directory)
            self.assertTrue(d.is_directory)
            self.assertNotIn('PRIVATE', repr(f))


class TestHostPipeline(unittest.TestCase):
    def audit(self, **overrides):
        kwargs = dict(compliant_host(), passwd_content='root:x:0:0::/root:/bin/bash\nuser:x:1000:1000::/home/user:/bin/bash\n',
            shadow_content='root:!:19000:1:90:7:30::\nuser:!:19000:1:90:7:30::\n',
            sshd_config_content='PermitRootLogin no\nPasswordAuthentication no\n',
            sshd_metadata_observation=F('/etc/ssh/sshd_config', 0, 0, 0o600, is_regular=True),
            ssh_service_observation=ServiceStateObservation('sshd', 'active', 'running'),
            prohibited_services_observations=[ServiceStateObservation(s, 'inactive', 'dead') for s in ('telnet','rsh','rlogin','ypbind','tftp')],
            audit_daemon_runtime=ServiceStateObservation('auditd', 'active', 'running'), audit_daemon_boot=ServiceBootObservation('auditd', 'enabled'))
        kwargs.update(overrides)
        return run_audit(**kwargs)

    def test_all_17_controls_in_full_audit_without_live_io(self):
        with patch('linsba.commands.subprocess.Popen', side_effect=AssertionError('unexpected command')), patch('linsba.observations.os.lstat', side_effect=AssertionError('unexpected metadata read')):
            findings = self.audit()
        self.assertEqual(len(findings), 22)
        self.assertEqual(len({f.control_id for f in findings}), 17)
        self.assertEqual(determine_exit_code(findings), 0)
        self.assertTrue(all(f.status == S.PASS for f in findings))

    def test_each_new_control_can_fail_independently(self):
        for overrides, control in ((dict(firewall_observations=[FirewallObservation(b, False) for b in ('ufw','firewalld','nftables')]), 'FW-001'),
                (dict(mac_observations=[MacObservation(b, False, False) for b in ('selinux','apparmor')]), 'SELINUX-001'),
                (dict(mac_observations=[MacObservation('selinux', True, False),MacObservation('apparmor',False,False)]), 'SELINUX-002'),
                (dict(passwd_metadata=F('/etc/passwd', 0, 0, 0o666, is_regular=True)), 'FILE-001'),
                (dict(shadow_metadata=F('/etc/shadow', 0, 0, 0o644, is_regular=True)), 'FILE-002'),
                (dict(temp_observations=[F('/tmp',0,0,0o777,is_directory=True)]), 'FILE-003')):
            with self.subTest(control=control):
                findings = self.audit(**overrides)
                self.assertEqual(next(f for f in findings if f.control_id==control).status, S.FAIL)
                self.assertEqual(determine_exit_code(findings), 1)

    def test_empty_injected_observations_remain_unknown(self):
        findings = self.audit(firewall_observations=[], mac_observations=[], temp_observations=[])
        self.assertEqual(determine_exit_code(findings), 2)
        self.assertTrue(all(f.status == S.UNKNOWN for f in findings if f.control_id in ('FW-001','SELINUX-001','SELINUX-002','FILE-003')))

    def test_cli_json_and_human_reports(self):
        findings = self.audit()
        for args in (['audit'], ['audit','--json']):
            with self.subTest(args=args), patch('linsba.cli.run_audit', return_value=findings), contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(args),0)
            if '--json' in args:
                self.assertEqual(len({f['control_id'] for f in json.loads(output.getvalue())}),17)
            else:
                self.assertIn('FILE-003', output.getvalue())

    def test_wrappers_respect_empty_injection_and_no_auto_remediation(self):
        with patch('linsba.host_checks.observe_firewalls') as fw, patch('linsba.host_checks.observe_mac') as mac, patch('linsba.host_checks.observe_file_metadata') as metadata:
            self.assertEqual(check_firewall([])[0].status,S.UNKNOWN)
            self.assertEqual(check_mac([])[0].status,S.UNKNOWN)
            self.assertEqual(check_temp_directories([], []),[])
        fw.assert_not_called()
        mac.assert_not_called()
        metadata.assert_not_called()


@unittest.skipUnless(platform.system()=='Linux', 'Linux POSIX validation')
class TestLinuxFilesystem(unittest.TestCase):
    def test_real_posix_mode_changes_are_detected(self):
        with tempfile.TemporaryDirectory() as directory:
            file=os.path.join(directory,'passwd')
            with open(file,'w') as stream: stream.write('fixture only')
            for mode in (0o600,0o644,0o666):
                os.chmod(file,mode)
                obs=observe_file_metadata(file)
                self.assertEqual(obs.mode,mode)
                # Policy UID is supplied to isolate the live mode behavior from runner identity.
                obs.uid=obs.gid=0
                self.assertEqual(evaluate_system_file_policy(obs).status,S.FAIL if mode==0o666 else S.PASS)
            os.chmod(directory,0o1777)
            obs=observe_file_metadata(directory)
            obs.uid=0
            self.assertEqual(evaluate_temp_directory_policy([obs],[directory])[0].status,S.PASS)
            link=os.path.join(directory,'link')
            os.symlink(file,link)
            self.assertEqual(evaluate_system_file_policy(observe_file_metadata(link)).status,S.UNKNOWN)
