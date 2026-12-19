import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from linsba.cli import main
from linsba.comparison import compare, load_report, outcome
from linsba.models import Finding, FindingStatus


def account(user, status):
    return Finding("AUTH-002", "Aging", FindingStatus(status), "90", "value", "source",
                   details={"username": user}).to_dict()


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def save(self, rows, name="report.json"):
        path = self.folder / name
        path.write_text(json.dumps(rows), encoding="utf-8")
        return path

    def test_reordering_and_verified_resolution(self):
        old = load_report(self.save([account("a", "FAIL"), account("b", "PASS")]))
        new = load_report(self.save([account("b", "FAIL"), account("a", "PASS")]))
        result, code = compare(old, new)
        self.assertEqual(code, 1)
        self.assertEqual(result["counts"]["resolved"], 1)
        self.assertEqual(result["counts"]["new_failure"], 1)
        self.assertEqual(result["changes"][0]["target"], "b")

    def test_changed_scope_is_incomplete(self):
        old = load_report(self.save([account("a", "FAIL")]))
        new = load_report(self.save([account("b", "PASS")]))
        result, code = compare(old, new)
        self.assertEqual(code, 2)
        for label in ("added", "removed"):
            self.assertEqual(result["counts"][label], 1)
        self.assertEqual(result["counts"]["resolved"], 0)

    def test_incomplete_is_never_resolved(self):
        for state in ("UNKNOWN", "ERROR"):
            self.assertEqual(outcome("FAIL", state), "newly_unverifiable")
            same = load_report(self.save([account("a", state)]))
            result, code = compare(same, same)
            self.assertEqual((code, result["unverified_after"]), (2, 1))
        self.assertEqual(outcome("FAIL", "WARN"), "changed")
        self.assertEqual(outcome("FAIL", "FAIL"), "persistent_failure")

    def test_duplicate_and_malformed(self):
        row = account("a", "FAIL")
        for rows in ([], {}, [row, row], [dict(row, details={})], [dict(row, status="BAD")]):
            with self.assertRaises(ValueError):
                load_report(self.save(rows))

    def test_cli_escapes_html_and_preserves_output(self):
        old = self.save([account("<script>", "FAIL")], "before.json")
        new = self.save([account("<script>", "PASS")], "after.json")
        target = self.folder / "changes.html"
        args = ["compare", str(old), str(new), "-o", str(target)]
        with patch("linsba.cli.run_audit", side_effect=AssertionError):
            self.assertEqual(main(args), 0)
        html = target.read_text(encoding="utf-8")
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>", html)
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            main(args)
        self.assertEqual(target.read_text(encoding="utf-8"), html)

    def test_audit_to_compare(self):
        path = str(self.folder / "before.json")
        with patch("linsba.cli.run_audit", return_value=[Finding("FW-001", "Firewall", FindingStatus.FAIL,
                                                               "active", "inactive", "ufw")]):
            self.assertEqual(main(["audit", "-o", path]), 1)
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(["compare", path, path, "--json"]), 1)
        self.assertEqual(json.loads(output.getvalue())["counts"]["persistent_failure"], 1)

    def test_invalid_input_creates_no_output(self):
        path = self.save([])
        target = self.folder / "invalid.html"
        with self.assertRaises(SystemExit) as error, redirect_stderr(io.StringIO()):
            main(["compare", str(path), str(path), "-o", str(target)])
        self.assertEqual(error.exception.code, 2)
        self.assertFalse(target.exists())
