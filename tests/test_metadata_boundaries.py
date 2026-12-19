"""Keep injected metadata independent of the host and reject non-Linux stat facts."""
import unittest
from unittest.mock import patch

from linsba.checks import check_ssh_config_permissions
from linsba.host_checks import check_system_files, check_temp_directories
from linsba.models import FindingStatus as S
from linsba.observations import FileMetadataObservation as F, observe_file_metadata


class TestInjectedGroupIdentity(unittest.TestCase):
    def test_injected_shadow_without_group_identity_stays_unknown_without_io(self):
        with patch('linsba.host_checks.observe_file_metadata', side_effect=AssertionError('unexpected stat')), patch('linsba.observations.observe_shadow_group_gid', side_effect=AssertionError('unexpected group lookup')):
            findings = check_system_files(passwd_metadata=F('passwd',0,0,0o644,is_regular=True), shadow_metadata=F('shadow',0,42,0o640,is_regular=True))
        self.assertEqual([f.status for f in findings], [S.PASS,S.UNKNOWN])

    def test_explicit_injected_group_identity_is_authoritative(self):
        for gid, expected in ((42,S.PASS),(43,S.FAIL)):
            with self.subTest(gid=gid), patch('linsba.observations.observe_shadow_group_gid', side_effect=AssertionError('unexpected group lookup')):
                f = check_system_files(passwd_metadata=F('passwd',0,0,0o644,is_regular=True), shadow_metadata=F('shadow',0,42,0o640,is_regular=True),shadow_gid=gid)[1]
                self.assertEqual(f.status,expected)

    def test_live_shadow_still_resolves_host_group(self):
        with patch('linsba.host_checks.observe_file_metadata', return_value=F('shadow',0,42,0o640,is_regular=True)) as metadata, patch('linsba.observations.observe_shadow_group_gid', return_value=42) as group:
            f = check_system_files(passwd_metadata=F('passwd',0,0,0o644,is_regular=True))[1]
        metadata.assert_called_once_with('/etc/shadow')
        group.assert_called_once_with()
        self.assertEqual(f.status,S.PASS)

    def test_live_passwd_does_not_trigger_injected_shadow_group_lookup(self):
        with patch('linsba.host_checks.observe_file_metadata', return_value=F('passwd',0,0,0o644,is_regular=True)), patch('linsba.observations.observe_shadow_group_gid', side_effect=AssertionError('unexpected group lookup')):
            f=check_system_files(shadow_metadata=F('shadow',0,42,0o640,is_regular=True))[1]
        self.assertEqual(f.status,S.UNKNOWN)


class TestPlatformMetadataBoundary(unittest.TestCase):
    def test_non_linux_does_not_collect_stat_metadata(self):
        for system in ('Windows','Darwin'):
            with self.subTest(system=system), patch('linsba.observations.platform.system',return_value=system), patch('linsba.observations.os.lstat',side_effect=AssertionError('unexpected stat')):
                obs=observe_file_metadata('/etc/passwd')
                self.assertIsNotNone(obs.error)
                self.assertIsNone(obs.uid)
                self.assertIsNone(obs.gid)
                self.assertIsNone(obs.mode)

    def test_all_metadata_controls_unknown_on_windows(self):
        with patch('linsba.observations.platform.system',return_value='Windows'), patch('linsba.observations.os.lstat',side_effect=AssertionError('unexpected stat')):
            findings=check_ssh_config_permissions()+check_system_files()+check_temp_directories()
        self.assertEqual({f.control_id for f in findings},{'SSH-003','FILE-001','FILE-002','FILE-003'})
        self.assertTrue(all(f.status==S.UNKNOWN for f in findings))

    def test_injected_linux_facts_still_work_on_windows(self):
        with patch('linsba.observations.platform.system',return_value='Windows'), patch('linsba.observations.os.lstat',side_effect=AssertionError('unexpected stat')):
            findings=check_system_files(passwd_metadata=F('passwd',0,0,0o644,is_regular=True),shadow_metadata=F('shadow',0,0,0o600,is_regular=True))
            findings+=check_temp_directories(['/tmp'],[F('/tmp',0,0,0o1777,is_directory=True)])
        self.assertTrue(all(f.status==S.PASS for f in findings))
