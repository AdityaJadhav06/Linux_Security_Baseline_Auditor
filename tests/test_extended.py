"""Extended profile coverage and boundaries."""
import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from linsba.cli import main
from linsba.host_checks import check_group_files
from linsba.kernel import EXTRA_SETTINGS, NETWORK_SETTINGS, check_settings
from linsba.observations import FileMetadataObservation
from linsba.reporting import render_html


class ExtendedTests(unittest.TestCase):
    def test_documented_ranges(self):
        for setting in EXTRA_SETTINGS + NETWORK_SETTINGS:
            control, name, _, accepted, maximum, _ = setting
            for value in range(maximum + 2):
                with self.subTest(name=name, value=value), patch("linsba.kernel.read_setting", return_value=str(value)):
                    result = check_settings([setting])[0]
                    expected = "UNKNOWN" if value > maximum else "PASS" if value in accepted else "FAIL"
                    self.assertEqual(result.status.value, expected)
                    self.assertEqual(result.control_id, control)
                    if expected == "FAIL":
                        self.assertIn("sysctl " + name, render_html([result]))

    def test_network_only(self):
        output = io.StringIO()
        with patch("linsba.cli.run_audit", side_effect=AssertionError), redirect_stdout(output):
            with patch("linsba.kernel.read_setting", side_effect=["0", "1", "1", "1", "0", "0"]):
                self.assertEqual(main(["audit", "--category", "net", "--json"]), 0)
        self.assertEqual(len(json.loads(output.getvalue())), 6)

    def test_missing_and_malformed_values(self):
        with patch("linsba.kernel.read_setting", side_effect=[None, "1 0", "bad", "9", "-1", ""]):
            results = check_settings(NETWORK_SETTINGS)
        self.assertEqual([f.status.value for f in results], ["UNKNOWN"] * 6)

    def test_group_metadata(self):
        group = FileMetadataObservation("/etc/group", 0, 0, 0o644, is_regular=True)
        private = FileMetadataObservation("/etc/gshadow", 0, 42, 0o640, is_regular=True)
        for gid, expected in [(42, "PASS"), (43, "FAIL"), (None, "UNKNOWN")]:
            with patch("linsba.host_checks.observe_file_metadata", side_effect=[group, private]):
                with patch("linsba.observations.observe_shadow_group_gid", return_value=gid):
                    rows = check_group_files()
            self.assertEqual([(f.control_id, f.status.value) for f in rows],
                             [("FILE-004", "PASS"), ("FILE-005", expected)])

    def test_unsafe_group_modes(self):
        files = [FileMetadataObservation("/etc/group", 0, 0, 0o664, is_regular=True),
                 FileMetadataObservation("/etc/gshadow", 0, 0, 0o644, is_regular=True)]
        with patch("linsba.host_checks.observe_file_metadata", side_effect=files):
            self.assertEqual([f.status.value for f in check_group_files()], ["FAIL", "FAIL"])

    def test_extended_kernel(self):
        output = io.StringIO()
        with patch("linsba.kernel.read_setting", return_value=None), redirect_stdout(output):
            self.assertEqual(main(["audit", "--extended", "--category", "kernel", "--summary", "--json"]), 2)
        self.assertEqual(json.loads(output.getvalue())["controls"], 10)
