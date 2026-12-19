"""Reproducible portfolio demo with injected facts; never changes host security."""
import argparse
import errno
import json
import os
from pathlib import Path
import sys
from typing import List, Optional

# This fixture demo intentionally runs checkout code without an installation.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from linsba.cli import determine_exit_code, run_audit
from linsba.comparison import compare, load_report, render_comparison
from linsba.host_observations import FirewallObservation, MacObservation
from linsba.observations import FileMetadataObservation as F, ServiceBootObservation, ServiceStateObservation as S
from linsba.reporting import save_report


def scenario(insecure=False):
    return run_audit(
        passwd_content='root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n',
        shadow_content='root:!:19000:1:90:7:30::\nalice:!:19000:1:90:7:30::\n',
        sshd_config_content='PermitRootLogin no\nPasswordAuthentication no\n',
        sshd_metadata_observation=F('/etc/ssh/sshd_config',0,0,0o600, is_regular=True),
        ssh_service_observation=S('sshd','active','running'),
        prohibited_services_observations=[S(s,'inactive','dead') for s in ('telnet','rsh','rlogin','ypbind','tftp')],
        audit_daemon_runtime=S('auditd','active','running'),
        audit_daemon_boot=ServiceBootObservation('auditd','enabled'),
        firewall_observations=[FirewallObservation('ufw',True)],
        mac_observations=[MacObservation('selinux',True,True)],
        passwd_metadata=F('/etc/passwd',0,0,0o666 if insecure else 0o644,is_regular=True),
        shadow_metadata=F('/etc/shadow',0,0,0o600,is_regular=True),
        temp_observations=[F(p,0,0,0o1777,is_directory=True) for p in ('/tmp','/var/tmp')],
    )


def _validate_output_dir(raw_path: str) -> Path:
    if not raw_path or "\x00" in raw_path:
        raise ValueError("output directory must be a non-empty path without NUL bytes")
    separators = os.sep + (os.altsep or "")
    trimmed = raw_path.rstrip(separators)
    if not trimmed or os.path.basename(trimmed) in ("", ".", ".."):
        raise ValueError("output directory must name a new directory")
    if os.path.lexists(trimmed):
        raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), raw_path)
    return Path(trimmed)


def write_demo_artifacts(raw_output_dir: str) -> int:
    output_dir = _validate_output_dir(raw_output_dir)
    before_json = json.dumps([f.to_dict() for f in scenario(True)], indent=2, allow_nan=False)
    after_json = json.dumps([f.to_dict() for f in scenario(False)], indent=2, allow_nan=False)

    before_path = output_dir / "before.json"
    after_path = output_dir / "after.json"
    comparison_path = output_dir / "comparison.html"
    created_dir = False
    written_files: List[Path] = []

    try:
        output_dir.mkdir(mode=0o700, exist_ok=False)
        created_dir = True
        save_report(before_path, before_json)
        written_files.append(before_path)
        save_report(after_path, after_json)
        written_files.append(after_path)
        result, comparison_code = compare(load_report(before_path), load_report(after_path))
        comparison_html = render_comparison(result, "html")
        save_report(comparison_path, comparison_html)
        written_files.append(comparison_path)
    except BaseException:
        if created_dir:
            for path in reversed(written_files):
                path.unlink(missing_ok=True)
            try:
                output_dir.rmdir()
            except OSError:
                pass
        raise
    return comparison_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the offline LINSBA fixture demo (never changes host security)."
    )
    parser.add_argument(
        "--output-dir",
        metavar="DIR",
        help="Create a new directory containing before.json, after.json, and comparison.html",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.output_dir is not None:
        try:
            return write_demo_artifacts(args.output_dir)
        except FileExistsError:
            parser.error("output directory already exists. Choose a new directory path")
        except (OSError, UnicodeError, ValueError) as exc:
            parser.error(f"could not write demo artifacts: {exc}")

    for name, insecure in (('before', True), ('after', False)):
        findings = scenario(insecure)
        print(json.dumps({'scenario': name, 'exit_code': determine_exit_code(findings),
                          'finding': next(f.to_dict() for f in findings if f.control_id == 'FILE-001')}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
