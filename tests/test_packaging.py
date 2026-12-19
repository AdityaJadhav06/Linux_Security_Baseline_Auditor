"""Focused tests for v1.0.0 packaging metadata, entry point, and example policy."""

import contextlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import linsba
from linsba.cli import main
from linsba.config import load_policy, read_example_policy

REPO_ROOT = Path(__file__).resolve().parents[1]
CANONICAL_POLICY = REPO_ROOT / "examples" / "server-policy.json"


class PackagingTests(unittest.TestCase):
    def test_version_matches_pyproject(self):
        pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        match = re.search(r'^version\s*=\s*"([^"]+)"\s*$', pyproject, re.MULTILINE)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), "1.0.0")
        self.assertEqual(linsba.__version__, "1.0.0")

    def test_single_canonical_example_policy_in_checkout(self):
        self.assertTrue(CANONICAL_POLICY.is_file())
        self.assertFalse((REPO_ROOT / "linsba" / "data" / "server-policy.json").exists())
        manifest = (REPO_ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        self.assertIn("include examples/server-policy.json", manifest.splitlines())

    def test_python_m_linsba_version(self):
        result = subprocess.run(
            [sys.executable, "-m", "linsba", "--version"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), f"linsba {linsba.__version__}")

    def test_python_m_linsba_example_policy_matches_canonical(self):
        result = subprocess.run(
            [sys.executable, "-m", "linsba", "example-policy"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = json.loads(CANONICAL_POLICY.read_text(encoding="utf-8"))
        self.assertEqual(json.loads(result.stdout), expected)
        self.assertEqual(result.stdout, read_example_policy() + "\n")

    def test_example_policy_output_is_exclusive_and_loadable(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "server-policy.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = main(["example-policy", "-o", str(target)])
            self.assertEqual((code, stdout.getvalue()), (0, ""))
            original = target.read_bytes()
            self.assertEqual(load_policy(target), load_policy(CANONICAL_POLICY))

            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                main(["example-policy", "-o", str(target)])
            self.assertEqual(error.exception.code, 2)
            self.assertEqual(target.read_bytes(), original)
            self.assertEqual(list(Path(folder).iterdir()), [target])

    def test_example_policy_reads_packaged_resource_without_checkout(self):
        with tempfile.TemporaryDirectory() as folder:
            package_dir = Path(folder) / "linsba"
            data_file = package_dir / "data" / "server-policy.json"
            data_file.parent.mkdir(parents=True)
            packaged_json = '{"version": 1, "profile": "baseline"}'
            data_file.write_text(packaged_json, encoding="utf-8")

            with patch("linsba.config.resources.files", return_value=package_dir), patch(
                "linsba.config.__file__", str(Path(folder) / "site-packages" / "linsba" / "config.py")
            ):
                self.assertEqual(read_example_policy(), packaged_json)

    def test_example_policy_missing_resource_exits_two(self):
        with tempfile.TemporaryDirectory() as folder:
            empty_pkg = Path(folder) / "empty_pkg"
            empty_pkg.mkdir()
            stderr = io.StringIO()
            with patch("linsba.config.resources.files", return_value=empty_pkg), patch(
                "linsba.config.__file__", str(empty_pkg / "config.py")
            ), contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as error:
                main(["example-policy"])
            self.assertEqual(error.exception.code, 2)
            self.assertIn("could not load example policy", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
