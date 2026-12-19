"""Regression tests for report views, safety and audit exit codes."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from linsba.cli import main
from linsba.models import Finding, FindingStatus
from linsba.reporting import render_html


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.rows = [
            Finding("SSH-001", "<script>alert(1)</script>", FindingStatus.UNKNOWN, "x", "y", "a & b"),
            Finding("FILE-001", "Account file", FindingStatus.FAIL, "0644", "0666", "mode", "Fix <mode>"),
            Finding("FILE-003", "Sticky bit", FindingStatus.PASS, "yes", "yes", "stat"),
        ]

    def invoke(self, *args):
        output = io.StringIO()
        with patch("linsba.cli.run_audit", return_value=self.rows), redirect_stdout(output):
            code = main(["audit", *args])
        return code, output.getvalue()

    def test_legacy_json(self):
        self.assertEqual(self.invoke("--json"), self.invoke("--format", "json"))
        self.assertEqual(json.loads(self.invoke("--json")[1]), [f.to_dict() for f in self.rows])

    def test_hidden_unknown_still_exits_two(self):
        code, data = self.invoke("--category", "SSH", "--only-failed", "--json")
        self.assertEqual((code, json.loads(data)), (2, []))

    def test_scoped_summary(self):
        code, data = self.invoke("--summary", "--category", "file", "--json")
        totals = json.loads(data)
        self.assertEqual((code, totals["controls"], totals["counts"]["PASS"]), (1, 2, 1))

    def test_html_escapes_fields_and_groups_failures_first(self):
        html = render_html(self.rows)
        self.assertNotIn("<script>", html)
        for value in ("&lt;script&gt;", "a &amp; b", "Fix &lt;mode&gt;", "Severity", "stat /etc/passwd"):
            self.assertIn(value, html)
        self.assertLess(html.index("FILE-001"), html.index("SSH-001"))

    def test_views(self):
        for fmt in ("html", "text"):
            code, result = self.invoke("--format", fmt, "--only-failed")
            self.assertEqual(code, 1)
            self.assertIn("FILE-001", result)
            self.assertNotIn("SSH-001", result)
            self.assertNotIn("FILE-001", self.invoke("--format", fmt, "--summary")[1])
            self.assertNotIn("\033", result)

    def test_output_is_exclusive(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "audit report.html"
            self.assertEqual(self.invoke("--format", "html", "-o", str(target)), (1, ""))
            original = target.read_bytes()
            self.assertIn(b"<!doctype html>", original)
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                self.invoke("-o", str(target))
            self.assertEqual(error.exception.code, 2)
            self.assertEqual(target.read_bytes(), original)
            self.assertEqual(list(Path(folder).iterdir()), [target])

    def test_conflicting_arguments(self):
        for args in (("--summary", "--only-failed"), ("--json", "--format", "html")):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.invoke(*args)
