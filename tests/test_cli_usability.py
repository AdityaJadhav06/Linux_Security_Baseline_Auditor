"""CLI target selection and fresh-checkout demo behavior."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from linsba.cli import build_parser, main
from linsba.comparison import compare, load_report, render_comparison
from linsba.reporting import save_report


class TestTempPathsOption(unittest.TestCase):
    def test_default_targets(self):
        self.assertEqual(build_parser().parse_args(['audit']).temp_paths, ['/tmp','/var/tmp'])

    def test_custom_targets_are_forwarded(self):
        with patch('linsba.cli.run_audit', return_value=[]) as audit, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(['audit','--temp-paths','/srv/team tmp','/srv/cache','--json']),0)
        self.assertEqual(audit.call_args.kwargs['temp_paths'],['/srv/team tmp','/srv/cache'])

    def test_option_requires_at_least_one_target(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            build_parser().parse_args(['audit','--temp-paths'])
        self.assertEqual(error.exception.code,2)


class TestCheckoutDemo(unittest.TestCase):
    @staticmethod
    def _demo_script():
        return Path(__file__).resolve().parents[1] / 'scripts' / 'demo_audit.py'

    @classmethod
    def _load_demo_module(cls):
        spec = importlib.util.spec_from_file_location('linsba_demo_audit_test', cls._demo_script())
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_demo_runs_outside_checkout_in_isolated_mode(self):
        script=self._demo_script()
        with tempfile.TemporaryDirectory() as directory:
            result=subprocess.run([sys.executable,'-I',str(script)],cwd=directory,capture_output=True,text=True,timeout=30,check=False)
        self.assertEqual(result.returncode,0,result.stderr)
        reports=[json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual([(r['scenario'],r['exit_code'],r['finding']['status']) for r in reports], [('before',1,'FAIL'),('after',0,'PASS')])

    def test_demo_output_dir_writes_valid_artifacts_in_isolated_mode(self):
        script = self._demo_script()
        with tempfile.TemporaryDirectory() as directory:
            out_dir = Path(directory) / 'demo-artifacts'
            proc = subprocess.run(
                [sys.executable, '-I', str(script), '--output-dir', str(out_dir)],
                cwd=directory,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout, '')
            self.assertEqual(
                {p.name for p in out_dir.iterdir()},
                {'before.json', 'after.json', 'comparison.html'},
            )
            before = load_report(out_dir / 'before.json')
            after = load_report(out_dir / 'after.json')
            self.assertEqual(before[('FILE-001', '/etc/passwd')]['status'], 'FAIL')
            self.assertEqual(after[('FILE-001', '/etc/passwd')]['status'], 'PASS')
            comparison, code = compare(before, after)
            self.assertEqual(code, 0)
            self.assertEqual(comparison['counts']['resolved'], 1)
            self.assertEqual(comparison['counts']['new_failure'], 0)
            html = (out_dir / 'comparison.html').read_text(encoding='utf-8')
            self.assertEqual(html, render_comparison(comparison, 'html') + '\n')
            self.assertIn('FILE-001', html)
            self.assertIn('resolved', html)
            self.assertIn("form-action 'none'", html)

    def test_demo_output_dir_refuses_existing_directory_and_preserves_contents(self):
        script = self._demo_script()
        with tempfile.TemporaryDirectory() as directory:
            existing = Path(directory) / 'existing'
            existing.mkdir()
            sentinel = existing / 'keep.txt'
            sentinel.write_text('unchanged', encoding='utf-8')
            proc = subprocess.run(
                [sys.executable, '-I', str(script), '--output-dir', str(existing)],
                cwd=directory,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn('already exists', proc.stderr)
            self.assertEqual(list(existing.iterdir()), [sentinel])
            self.assertEqual(sentinel.read_text(encoding='utf-8'), 'unchanged')

    def test_demo_output_dir_refuses_invalid_paths_without_creating_anything(self):
        demo = self._load_demo_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            existing_file = base / 'file.txt'
            existing_file.write_text('keep', encoding='utf-8')
            missing = base / 'missing-name'
            bad_paths = [
                '',
                '.',
                '..',
                str(missing) + os.sep + '.',
                str(missing) + os.sep + '..',
                str(missing / 'nested'),
                str(existing_file),
                str(base / 'bad\x00name'),
            ]
            for bad in bad_paths:
                with self.subTest(path=bad), contextlib.redirect_stdout(io.StringIO()) as stdout, contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                    demo.main(['--output-dir', bad])
                self.assertEqual(error.exception.code, 2)
                self.assertEqual(stdout.getvalue(), '')
            self.assertEqual(existing_file.read_text(encoding='utf-8'), 'keep')
            self.assertEqual(list(base.iterdir()), [existing_file])

    def test_demo_output_dir_cleans_up_on_write_failure(self):
        demo = self._load_demo_module()
        for fail_on in (1, 2, 3):
            with self.subTest(fail_on=fail_on), tempfile.TemporaryDirectory() as directory:
                base = Path(directory)
                out_dir = base / 'demo-artifacts'
                calls = 0

                def flaky_save(path, content):
                    nonlocal calls
                    calls += 1
                    if calls == fail_on:
                        raise OSError('disk full')
                    return save_report(path, content)

                with patch.object(demo, 'save_report', side_effect=flaky_save), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                    demo.main(['--output-dir', str(out_dir)])
                self.assertEqual(error.exception.code, 2)
                self.assertFalse(out_dir.exists())
                self.assertEqual(list(base.iterdir()), [])

    def test_demo_output_dir_preserves_competing_after_json_on_conflict(self):
        demo = self._load_demo_module()
        with tempfile.TemporaryDirectory() as directory:
            out_dir = Path(directory) / 'demo-artifacts'
            competing_content = '{"competing": true}\n'
            calls = 0

            def racing_save(path, content):
                nonlocal calls
                calls += 1
                if calls == 2:
                    path.write_text(competing_content, encoding='utf-8')
                return save_report(path, content)

            with patch.object(demo, 'save_report', side_effect=racing_save), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                demo.main(['--output-dir', str(out_dir)])
            self.assertEqual(error.exception.code, 2)
            self.assertTrue(out_dir.exists())
            self.assertFalse((out_dir / 'before.json').exists())
            self.assertFalse((out_dir / 'comparison.html').exists())
            after_path = out_dir / 'after.json'
            self.assertTrue(after_path.exists())
            self.assertEqual(after_path.read_text(encoding='utf-8'), competing_content)
            self.assertEqual(list(out_dir.iterdir()), [after_path])

    def test_demo_output_dir_cleans_up_on_comparison_failure(self):
        demo = self._load_demo_module()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            out_dir = base / 'demo-artifacts'
            with patch.object(demo, 'compare', side_effect=ValueError('boom')), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                demo.main(['--output-dir', str(out_dir)])
            self.assertEqual(error.exception.code, 2)
            self.assertFalse(out_dir.exists())
            self.assertEqual(list(base.iterdir()), [])

    def test_demo_output_dir_accepts_trailing_separator(self):
        demo = self._load_demo_module()
        with tempfile.TemporaryDirectory() as directory:
            out_dir = Path(directory) / 'demo-artifacts'
            code = demo.main(['--output-dir', str(out_dir) + os.sep])
            self.assertEqual(code, 0)
            self.assertEqual(
                {p.name for p in out_dir.iterdir()},
                {'before.json', 'after.json', 'comparison.html'},
            )
