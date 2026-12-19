import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from linsba.cli import main
from linsba.kernel import check_kernel
from linsba.models import FindingStatus
from linsba.reporting import render_html


class KernelChecks(unittest.TestCase):
    def test_accepted_values(self):
        with patch("linsba.kernel.read_setting", side_effect=["2", "1", "1", "1", "1", "2"]):
            self.assertEqual([f.status.value for f in check_kernel()], ["PASS"] * 6)

    def test_weak_values_and_html_guidance(self):
        with patch("linsba.kernel.read_setting", side_effect=["1", "0", "0", "0", "0", "0"]):
            findings = check_kernel()
        self.assertTrue(all(f.status == FindingStatus.FAIL for f in findings))
        self.assertIn("sysctl kernel.randomize_va_space", render_html(findings))

    def test_unverified_values(self):
        with patch("linsba.kernel.read_setting", side_effect=[None, "9", "secret", "", "-1", "1 2"]):
            findings = check_kernel()
        self.assertTrue(all(f.status == FindingStatus.UNKNOWN for f in findings))
        self.assertNotIn("secret", render_html(findings))

    def test_kernel_only_skips_account_collection(self):
        output = io.StringIO()
        with patch("linsba.cli.run_audit") as audit, patch("linsba.kernel.read_setting", return_value="0"):
            with redirect_stdout(output):
                self.assertEqual(main(["audit", "--category", "kernel", "--json"]), 1)
            audit.assert_not_called()
        self.assertEqual(len(json.loads(output.getvalue())), 6)

    def test_read_errors(self):
        with patch("pathlib.Path.open", side_effect=PermissionError):
            self.assertTrue(all(f.status == FindingStatus.UNKNOWN for f in check_kernel()))
