"""Regression tests for v0.9.0 input validation, safe rendering, and output writes."""
import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from linsba.cli import main
from linsba.comparison import compare, load_report, render_comparison
from linsba.config import load_policy
from linsba.json_input import read_json
from linsba.models import Finding, FindingStatus
from linsba.reporting import format_human_readable, render_html, save_report


def _row(**overrides):
    data = Finding(
        "AUTH-002",
        "Password aging",
        FindingStatus.FAIL,
        "90",
        "120",
        "shadow",
        details={"username": "alice"},
    ).to_dict()
    data.update(overrides)
    return data


class TestStrictJsonInput(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def test_rejects_nonstandard_constants_in_policy_and_report(self):
        for constant in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(constant=constant):
                policy_path = self.folder / f"policy_{constant}.json"
                policy_path.write_text(f'{{"version": 1, "min_days": {constant}}}', encoding="utf-8")
                with self.assertRaises(ValueError):
                    load_policy(policy_path)
                with patch("linsba.cli.run_audit") as audit, contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                    main(["audit", "--policy", str(policy_path)])
                self.assertEqual(error.exception.code, 2)
                audit.assert_not_called()

                report_path = self.folder / f"report_{constant}.json"
                report_path.write_text(
                    f'[{{"control_id": "FW-001", "title": "Firewall", "status": "FAIL", '
                    f'"observed": "x", "expected": "y", "evidence": "z", "details": {{"n": {constant}}}}}]',
                    encoding="utf-8",
                )
                with self.assertRaises(ValueError):
                    load_report(report_path)

    def test_accepts_valid_utf8_bom_json(self):
        path = self.folder / "bom.json"
        path.write_bytes(b"\xef\xbb\xbf" + b'{"version": 1}')
        self.assertEqual(read_json(path, 1024), {"version": 1})

    def test_rejects_directory_input(self):
        with self.assertRaises(OSError):
            read_json(self.folder, 1024)


class TestComparisonValidationAndRendering(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def save_raw(self, text, name="report.json"):
        path = self.folder / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_rejects_surrogates_in_all_text_fields(self):
        for field in ("title", "observed", "expected", "evidence", "remediation"):
            with self.subTest(field=field):
                raw = json.dumps([_row(**{field: "bad\ud800text"})], ensure_ascii=True)
                with self.assertRaisesRegex(ValueError, "invalid Unicode"):
                    load_report(self.save_raw(raw, f"surrogate_{field}.json"))

    def test_rejects_invalid_remediation_and_policy_id(self):
        for override in (
            {"remediation": 123},
            {"remediation": ["fix"]},
            {"policy_id": ""},
            {"policy_id": "abc"},
            {"policy_id": 99},
        ):
            with self.subTest(override=override):
                path = self.save_raw(json.dumps([_row(**override)]))
                with self.assertRaises(ValueError):
                    load_report(path)

    def test_accepts_legacy_row_without_optional_fields(self):
        row = _row()
        row.pop("remediation", None)
        row.pop("policy_id", None)
        loaded = load_report(self.save_raw(json.dumps([row])))
        self.assertEqual(len(loaded), 1)
        result, code = compare(loaded, loaded)
        self.assertEqual(code, 1)
        self.assertEqual(result["counts"]["persistent_failure"], 1)

    def test_render_comparison_rejects_unknown_format(self):
        result = {
            "counts": {"new_failure": 0, "persistent_failure": 0, "newly_unverifiable": 0,
                       "removed": 0, "added": 0, "resolved": 0, "changed": 0, "unchanged": 0},
            "unverified_after": 0,
            "changes": [],
        }
        with self.assertRaises(ValueError):
            render_comparison(result, "xml")

    def test_render_comparison_escapes_all_untrusted_fields(self):
        untrusted = {
            "counts": {"new_failure": 1, "persistent_failure": 0, "newly_unverifiable": 0,
                       "removed": 0, "added": 0, "resolved": 0, "changed": 0, "unchanged": 0},
            "unverified_after": 0,
            "changes": [{
                "control_id": "<b>C</b>\n[PASS] SPOOF",
                "target": "<script>x</script>\x1b[31m\n[PASS] BAD",
                "title": "title",
                "before": "<i>old</i>",
                "after": "<u>new</u>",
                "outcome": "new_failure<img src=x>",
            }],
        }
        html = render_comparison(untrusted, "html")
        self.assertIn("form-action 'none'", html)
        for forbidden in ("<b>C</b>", "<script>", "<i>old</i>", "<u>new</u>", "<img src=x>"):
            self.assertNotIn(forbidden, html)
        self.assertIn("&lt;b&gt;C&lt;/b&gt;", html)
        self.assertIn("&lt;script&gt;x&lt;/script&gt;", html)

        text = render_comparison(untrusted, "text")
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\n[PASS]", text)
        self.assertIn("\\x1b", text)
        self.assertIn("\\n", text)


class TestTerminalAndHtmlRendering(unittest.TestCase):
    def test_format_human_readable_escapes_embedded_newlines_and_controls(self):
        finding = Finding(
            "FILE-001",
            "Title\n[PASS] SPOOF - fake\x1b[32m",
            FindingStatus.FAIL,
            "0644\r\nExpected: spoof",
            "0666\n[PASS] AUTH-001 - UID 0 accounts\u202e",
            "stat\x9b31m",
            "Fix\nRemediation: spoofed",
        )
        rendered = format_human_readable([finding])
        self.assertNotIn("\x1b", rendered)
        self.assertNotIn("\x9b", rendered)
        self.assertNotIn("\u202e", rendered)
        lines = rendered.splitlines()
        self.assertEqual(len(lines), 7)  # header, Expected, Observed, Evidence, Remediation, blank, summary
        self.assertTrue(lines[0].startswith("[FAIL] FILE-001 - Title\\n[PASS] SPOOF"))
        self.assertIn("\\r\\nExpected: spoof", lines[1])
        self.assertIn("\\n[PASS] AUTH-001", lines[2])
        self.assertIn("\\u202e", lines[2])
        self.assertIn("\\x9b31m", lines[3])
        self.assertIn("\\nRemediation: spoofed", lines[4])

    def test_render_html_escapes_control_id_and_title(self):
        finding = Finding("<b>X</b>", "<svg onload=1>", FindingStatus.FAIL, "a", "b", "c")
        html = render_html([finding])
        self.assertNotIn("<b>X</b>", html)
        self.assertNotIn("<svg", html)
        self.assertIn("&lt;b&gt;X&lt;/b&gt;", html)
        self.assertIn("&lt;svg onload=1&gt;", html)


class TestSafeFileWrites(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def test_rejects_invalid_output_paths_without_creating_files(self):
        bad_paths = [
            "",
            ".",
            "..",
            str(self.folder) + os.sep,
            str(self.folder / "bad\x00name.json"),
        ]
        if os.altsep:
            bad_paths.append(str(self.folder) + os.altsep)
        for bad in bad_paths:
            with self.subTest(path=bad), self.assertRaises(ValueError):
                save_report(bad, "content")
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_rejects_dot_leaf_components_without_creating_parent(self):
        missing = self.folder / "missing-name"
        bad_paths = [
            str(missing) + os.sep + ".",
            str(missing) + os.sep + "..",
            f"{missing}/.",
            f"{missing}/..",
        ]
        for bad in bad_paths:
            with self.subTest(path=bad), self.assertRaises(ValueError):
                save_report(bad, "content")
        self.assertFalse(missing.exists())
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_rejects_unencodable_content_without_temp_file(self):
        target = self.folder / "report.txt"
        with patch("linsba.reporting.tempfile.NamedTemporaryFile", side_effect=AssertionError("temp file created")):
            with self.assertRaises(UnicodeEncodeError):
                save_report(target, "bad\ud800text")
        self.assertFalse(target.exists())

    def test_existing_file_fails_before_temp_file(self):
        target = self.folder / "existing.txt"
        target.write_text("original", encoding="utf-8")
        with patch("linsba.reporting.tempfile.NamedTemporaryFile", side_effect=AssertionError("temp file created")):
            with self.assertRaises(FileExistsError):
                save_report(target, "replacement")
        self.assertEqual(target.read_text(encoding="utf-8"), "original")

    def test_writes_new_file_cleanly(self):
        target = self.folder / "new.json"
        save_report(target, '{"ok": true}')
        self.assertEqual(target.read_text(encoding="utf-8"), '{"ok": true}\n')
        self.assertEqual(list(self.folder.iterdir()), [target])

    def test_cli_rejects_empty_output_flag(self):
        report_file = self.folder / "r.json"
        report_file.write_text(json.dumps([_row()]), encoding="utf-8")
        for argv in (
            ["example-policy", "-o", ""],
            ["compare", str(report_file), str(report_file), "-o", ""],
            ["audit", "-o", ""],
        ):
            with self.subTest(argv=argv), patch(
                "linsba.cli.run_audit", return_value=[Finding("FW-001", "FW", FindingStatus.PASS, "a", "b", "c")]
            ), contextlib.redirect_stdout(io.StringIO()) as stdout, contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                main(argv)
            self.assertEqual(error.exception.code, 2)
            self.assertEqual(stdout.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
