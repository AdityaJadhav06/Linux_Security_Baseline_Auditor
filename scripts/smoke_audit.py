"""Read-only live-host smoke validation; accepts legitimate audit failure codes."""
import json
import platform
import subprocess
import sys

# Isolated mode ignores cwd and PYTHONPATH: validate the installed distribution.
result = subprocess.run([sys.executable, '-I', '-m', 'linsba.cli', 'audit', '--json'],
                        capture_output=True, text=True, timeout=120, check=False)
assert result.returncode in (0, 1, 2), 'CLI execution failed'
try:
    findings = json.loads(result.stdout)
except ValueError:
    raise SystemExit('No valid audit report. Install linsba into this interpreter first: python -m pip install -e .')
expected = {'AUTH-001', 'AUTH-002', 'AUTH-003', 'AUTH-004', 'SSH-001', 'SSH-002',
            'SSH-003', 'SSH-004', 'SERVICE-001', 'SERVICE-002', 'SERVICE-003',
            'FW-001', 'SELINUX-001', 'SELINUX-002', 'FILE-001', 'FILE-002', 'FILE-003'}
assert {f['control_id'] for f in findings} == expected, 'Control coverage incomplete'
assert all(f['status'] in ('PASS', 'WARN', 'FAIL', 'UNKNOWN', 'ERROR') for f in findings)
if platform.system() != 'Linux':
    metadata_controls = {'SSH-003', 'FILE-001', 'FILE-002', 'FILE-003'}
    assert all(f['status'] == 'UNKNOWN' for f in findings if f['control_id'] in metadata_controls), 'Non-Linux metadata must not yield Linux permission verdicts'
print('Live-host report validated:', len(expected), 'controls;', len(findings), 'findings')
