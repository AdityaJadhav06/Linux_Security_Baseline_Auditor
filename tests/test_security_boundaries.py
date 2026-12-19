"""Regression tests for malformed evidence and subprocess diagnostic leakage."""
import json
import subprocess
import unittest
from unittest.mock import Mock, patch

from linsba.observations import observe_passwd, observe_shadow, observe_sshd_config, observe_service_state
from linsba.checks import check_ssh_service
from linsba.models import FindingStatus


class TestSecurityBoundaries(unittest.TestCase):
    def test_load_state_is_collected_and_unrecognized_values_sanitized(self):
        obs=observe_service_state(command_output='LoadState=loaded\nActiveState=inactive\nSubState=dead\n')
        self.assertEqual(obs.load_state,'loaded')
        obs=observe_service_state(command_output='LoadState=PRIVATE\nActiveState=inactive\nSubState=dead\n')
        self.assertIsNotNone(obs.error)
        self.assertNotIn('PRIVATE',repr(obs))

    def test_service_diagnostics_do_not_escape(self):
        with patch('linsba.observations.capture_command', return_value=Mock(error=None, code=77, output='PRIVATE', stderr='PRIVATE')):
            findings = check_ssh_service()
        text = json.dumps([f.to_dict() for f in findings])
        self.assertNotIn('PRIVATE', text)
        self.assertNotIn('77', text)
        self.assertEqual(findings[0].status, FindingStatus.UNKNOWN)

    def test_ambiguous_service_properties_do_not_pass(self):
        for output in ('ActiveState=active\nActiveState=inactive\nSubState=running',
                       'ActiveState=active\nSubState=', 'ActiveState=PRIVATE\nSubState=running'):
            with self.subTest(output=output):
                obs = observe_service_state(command_output=output)
                self.assertIsNotNone(obs.error)
                self.assertNotIn('PRIVATE', repr(obs))

    def test_service_oserror_and_timeout_are_sanitized(self):
        for error in (OSError('PRIVATE'), subprocess.TimeoutExpired(['PRIVATE'], 5)):
            with self.subTest(error=error), patch('linsba.commands.subprocess.Popen', side_effect=error):
                obs = observe_service_state()
                self.assertIsNotNone(obs.error)
                self.assertNotIn('PRIVATE', repr(obs))

    def test_malformed_text_encoding_produces_observation_error(self):
        for observer in (observe_passwd, observe_shadow, observe_sshd_config):
            with self.subTest(observer=observer.__name__), patch('builtins.open', side_effect=UnicodeDecodeError('utf8',b'\xff',0,1,'PRIVATE')):
                obs = observer()
                self.assertIsNotNone(obs.error)
                self.assertNotIn('PRIVATE', repr(obs))
