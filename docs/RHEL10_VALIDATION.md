# RHEL 10.3 disposable-clone validation

Date: 2026-11-15. Source tested: local commit `75b962c` (security-review fixes).

## Environment and access

- The test used a disposable VirtualBox clone. The primary lab VM remained powered off.
- RHEL 10.3, Python 3.12.16, systemd 257; SELinux was Enforcing.
- Guest identity checked using the console SSH host fingerprint and its separate
  VirtualBox adapter MAC before authentication.
- Owner authorized a dedicated temporary SSH public key; no password or private
  key was shared. The key is revoked at the end of validation.
- Owner chose no snapshot because this full clone is disposable.
- Source, virtual environment, fixture files and guest evidence were confined to
  a dedicated `/var/tmp/linsba-validation.*` workspace. No system-wide install.

## Automated execution on the guest

| Check | Result |
|---|---|
| Full standard-library unittest suite | 423 tests, all passed, no skips |
| Isolated virtual-environment package installation | Passed |
| Installed-package smoke (Python isolated mode) | Passed; all 17 control IDs, 24 root findings |
| Linux FIFO/nonregular-source regressions | Passed as part of the suite |
| Controlled acceptance cases below | 22/22 passed |

## Actual host baseline reports

These reports used real guest account sources, SSH config, service managers,
firewall state, kernel MAC interfaces and filesystem metadata. They did not apply
remediation. Counts are findings, not distinct control IDs.

| Execution identity | Exit | Controls | Findings | PASS | FAIL | UNKNOWN | ERROR |
|---|---:|---:|---:|---:|---:|---:|---:|
| root | 1 | 17 | 24 | 17 | 5 | 2 | 0 |
| nobody (runuser) | 2 | 17 | 22 | 16 | 0 | 6 | 0 |

Root failures concerned AUTH-002/003 account-policy settings and AUTH-004 root
password state. Both SSH configuration controls were UNKNOWN because effective
scope was unresolved. No authentication remediation was applied.

The unprivileged run preserved UNKNOWN for inaccessible authentication evidence
and firewall queries; it did not turn unavailable evidence into PASS. Metadata
can remain readable even where file contents are inaccessible. Different account
finding counts are expected when correlation cannot read shadow content.

Both reports passed scans for common password-hash and private-key markers. This
is bounded evidence, not a universal proof that all sensitive-data paths are safe.
Raw reports remain local and are not committed; this summary contains no regular-account
names, hashes, private keys, guest addresses or raw command diagnostics.

## Controlled before/after evidence

These cases used real file I/O and metadata on synthetic fixtures in the temporary
workspace. They did not modify the real passwd, shadow, SSH or temp configuration.

1. Secure synthetic baseline: relevant authentication, SSH and file controls PASS.
2. Duplicate UID-zero fixture: AUTH-001 FAIL.
3. Out-of-baseline password aging fixture: AUTH-002 FAIL.
4. Out-of-baseline inactivity fixture: AUTH-003 FAIL.
5. Synthetic unlocked root password: AUTH-004 FAIL; synthetic secret absent in JSON.
6. Explicit global root SSH allowed: SSH-001 FAIL.
7. Explicit global SSH password authentication allowed: SSH-002 FAIL.
8. Conditional-only SSH directives: SSH-001/002 UNKNOWN.
9. Late Match override: affected SSH control UNKNOWN.
10. Include before global settings: SSH-001/002 UNKNOWN.
11. Include after global settings: SSH-001/002 UNKNOWN.
12. World-writable SSH config fixture: SSH-003 FAIL.
13. Executable SSH config fixture: SSH-003 FAIL.
14. World-writable passwd fixture: FILE-001 FAIL.
15. World-readable shadow fixture: FILE-002 FAIL.
16. Temporary-directory fixture without sticky bit: FILE-003 FAIL.
17. Directory used as SSH source: content controls UNKNOWN, SSH-003 FAIL.
18. FIFO used as SSH source: returns without hanging, content UNKNOWN, SSH-003 FAIL.
19. Symlink used as SSH source: affected SSH controls UNKNOWN.
20. Restored fixture baseline: affected SSH and file controls PASS again.
21. One real running sshd observation: required-service PASS, prohibited-service FAIL.
22. One real inactive debug-shell observation: required-service FAIL, prohibited-service PASS.

For cases 21/22, services were observed only: no service was enabled, stopped or
started. Configuring a prohibited list for a policy test does not imply the actual
baseline prohibits SSH. Suggested remediation text was never executed.

Contents, ownership and modes of monitored account/SSH/SELinux configuration
files, and ownership/modes of `/tmp` and `/var/tmp`, matched before and after the
fixture exercise. Logs, transient runtime state and files created in the validation
workspace were not part of that comparison. This does not claim the entire VM was
bit-for-bit unchanged.

## Remaining acceptance work

- Ubuntu/AppArmor/UFW disposable VM validation is not run.
- Live firewall on/off, SELinux enforcing/permissive and auditd boot-state
  transitions are not run; current active/enforcing/enabled states were observed.
- Real account mutations and critical system-file permission changes were not
  used for negative tests; synthetic account files and controlled filesystem
  objects supplied that coverage.
- No claim of complete RHEL compatibility or production readiness is made from
  this single guest plus fixture coverage.

Follow VM_ACCEPTANCE.md for the remaining matrix. Keep root and unprivileged
results separate, preserve UNKNOWN explanations and identify fixture evidence.
