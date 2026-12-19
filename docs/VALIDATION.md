# Validation and reproducible demo

From the repository root with Python 3.9 or newer:

```sh
python -m pip install -e .
python -m unittest discover tests -v
python scripts/smoke_audit.py
python scripts/demo_audit.py
```

The demo uses synthetic observations: its first report fails FILE-001 with 0666 and
its second passes with 0644. It does not modify /etc/passwd or change host security.
The demo also runs directly from a fresh checkout without installation. The smoke
test deliberately uses Python isolated mode and requires an installation in the
selected interpreter; cwd and PYTHONPATH cannot substitute checkout imports.
Label it as a fixture demo in portfolio material. Unit tests also exhaustively check
all 4096 permission/special-bit combinations for each of passwd and shadow policies.

CI runs on Ubuntu and Windows with Python 3.9 and 3.13. Ubuntu additionally executes
real POSIX mode and symlink tests on disposable files. The live smoke command runs
the actual CLI against its host and validates all 17 control IDs, JSON and exit codes.
Audit FAIL/UNKNOWN results on a CI runner are legitimate and do not fail the smoke
test; an unexpected process error, malformed report or missing control does.

## Host lab acceptance

See [the Ubuntu/RHEL 10 procedure](VM_ACCEPTANCE.md) for disposable-clone setup,
non-mutating connection checks, concrete commands, and the acceptance record.

Use disposable Linux VMs for distribution acceptance. Before manually changing any
configuration, take a snapshot and follow distribution documentation. LINSBA itself
only observes. Run `python -m linsba.cli audit --json` before and after each manual
change. Keep sanitized findings as evidence; never publish real shadow files.

Validate the following on both an AppArmor-based host and an SELinux-based host:

1. Record distribution/Python/systemd versions and privilege level.
2. Run all tests and a live audit; explain each UNKNOWN rather than treating it as PASS.
3. Manually vary an SSH option, a required/prohibited service, auditd boot enablement,
   firewall state, MAC mode, passwd/shadow permissions and temp sticky bit in the VM.
4. Confirm corresponding findings and restore the snapshot afterwards.
5. Repeat with unprivileged execution to check permission-denied UNKNOWN behavior.

Full VM before/after acceptance is separate from CI and remains necessary before
advertising broad distro compatibility. Do not apply demo configurations to a real
workstation or production server.
