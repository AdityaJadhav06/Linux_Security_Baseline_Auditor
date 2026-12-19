import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from linsba.cli import main, run_audit
from linsba.config import load_policy
from linsba.comparison import compare, load_report
from linsba.observations import ServiceStateObservation as Service


class PolicyTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "policy.json"

    def policy(self, **fields):
        self.path.write_text(json.dumps({"version": 1, **fields}), encoding="utf-8")
        return load_policy(self.path)

    def test_invalid_policies(self):
        for fields in ({"version": True}, {"typo": 1}, {"min_days": -1}, {"max_days": False},
                       {"min_days": 6, "max_days": 5}, {"max_inactive_days": 100000},
                       {"require_services": ["--help"]}, {"prohibit_services": ["sshd"]},
                       {"require_services": ["telnet"]}, {"profile": "other"},
                       {"require_services": ["a"], "prohibit_services": ["a"]}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.policy(**fields)

    def test_reject_duplicate_fields_before_collection(self):
        self.path.write_text('{"version":1,"version":1}')
        with patch("linsba.cli.run_audit") as audit, redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main(["audit", "--policy", str(self.path)])
        audit.assert_not_called()

    def test_canonical_identifier(self):
        a = self.policy(require_services=["a", "b"])
        b = self.policy(require_services=["b", "a"], min_days=1)
        self.assertEqual(a.fingerprint(1000), b.fingerprint(1000))
        self.assertNotEqual(a.fingerprint(1000), b.fingerprint(2000))

    def test_custom_thresholds_and_services(self):
        policy = self.policy(max_days=60, max_inactive_days=14, require_services=["chronyd"],
                             prohibit_services=["vsftpd"])
        rows = run_audit(policy=policy, passwd_content="alice:x:1000:1000::/home/alice:/bin/bash\n",
                         shadow_content="alice:!:19000:1:90:7:30::\n", sshd_config_content="",
                         ssh_service_observation=Service("ssh", "active", "running"),
                         required_services_observations=[Service("ssh", "active", "running"),
                                                         Service("chronyd", "inactive", "dead")],
                         prohibited_services_observations=[Service("vsftpd", "active", "running")],
                         firewall_observations=[], mac_observations=[], temp_observations=[])
        self.assertTrue(all(f.to_dict()["policy_id"] == policy.fingerprint(1000) for f in rows))
        for cid in ("AUTH-002", "AUTH-003", "SERVICE-001", "SERVICE-002"):
            self.assertTrue(any(f.status.value == "FAIL" and f.control_id == cid for f in rows), cid)
        self.assertTrue(any(f.details.get("service") == "telnet" for f in rows))

    def test_report_comparison_guard(self):
        reports = []
        for days in (30, 90):
            self.policy(profile="extended", max_days=days)
            target = self.path.with_name(f"{days}.json")
            with patch("linsba.kernel.read_setting", return_value="0"):
                main(["audit", "--policy", str(self.path), "--category", "net", "-o", str(target)])
            reports.append(load_report(target))
        with self.assertRaisesRegex(ValueError, "policy mismatch"):
            compare(*reports)
        self.assertEqual(compare(reports[0], reports[0])[0]["counts"]["persistent_failure"], 3)
        for row in reports[1].values():
            row.pop("policy_id")
        with self.assertRaises(ValueError):
            compare(*reports)

    def test_profile_conflicts(self):
        self.policy()
        for flags in (["--extended"], ["--include-kernel"], ["--category", "net"]):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                main(["audit", "--policy", str(self.path), *flags])

    def test_policy_in_human_reports(self):
        policy = self.policy(profile="extended")
        for fmt in ("text", "html", "json"):
            output = io.StringIO()
            with redirect_stdout(output), patch("linsba.kernel.read_setting", return_value=None):
                main(["audit", "--policy", str(self.path), "--category", "kernel", "--summary", "--format", fmt])
            self.assertIn(policy.fingerprint(1000)[:12], output.getvalue())
