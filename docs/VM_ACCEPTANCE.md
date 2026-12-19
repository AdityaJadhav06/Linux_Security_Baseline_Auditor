# Disposable Ubuntu and RHEL 10 acceptance procedure

The [v1.0.0 live validation](VM_1_0.md) and historic
[VMware validation record](VM_RESULTS.md) cover selected live checks on
both distributions. See also the [earlier RHEL results](RHEL10_VALIDATION.md).
Use the procedure below for additional acceptance cases.

## Prepare separate disposable systems

1. Keep the primary RHCSA/security lab untouched. Use a separately named full
   clone of RHEL 10 and a separate supported Ubuntu VM. In VirtualBox, generate
   new MAC addresses for clones; never run copies with duplicate network identity.
2. Attach NAT for package downloads and an appropriate host-only adapter for
   host access. Keep the guests off bridged/public networks for these experiments.
3. Use the guest console to record OS version and its host-only IPv4 address:

   ```sh
   cat /etc/os-release
   uname -r
   ip -4 -brief address
   python3 --version
   systemctl --version
   ```

4. Before changing state, take a snapshot of each disposable guest. Use a local
   console for firewall/SSH changes so losing SSH does not strand the session.
   Do not apply these experiments to the original lab VM or production systems.
5. Install Python 3.9+ and venv/pip using the guest's approved distribution repos.
   On Ubuntu the python3-venv package is normally needed. RHEL repository access
   depends on its existing entitlement/setup; do not share subscription secrets.
6. Transfer an authorized checkout via Git or an archive/VirtualBox shared
   folder. Never put tokens/passwords in shell history or source files.

## Verify connectivity without changing the guest

After the disposable guest is running, get its host-only IP from its console.
On Windows, replace the example variables below with that specific guest's values:

```powershell
$guestAddress = 'REPLACE_WITH_DISPOSABLE_GUEST_IP'
Test-NetConnection -ComputerName $guestAddress -Port 22
ssh -o BatchMode=yes -o ConnectTimeout=5 user@$guestAddress true
```

A successful TCP probe establishes transport reachability only. An SSH host-key
prompt or authentication failure does not mean the guest is unreachable. Verify
the host-key fingerprint against the guest console before accepting it yourself;
do not disable host-key checks. Configure authentication yourself if needed.
Do not send passwords or private keys to an assistant. SSH is optional: all steps
below can be executed through the disposable VM's console.

## Install and establish the unmodified baseline

From the project root in each disposable guest:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
python -m unittest discover tests -v
python scripts/demo_audit.py
python scripts/smoke_audit.py
mkdir -p acceptance-evidence
python -m linsba.cli audit --json > acceptance-evidence/unprivileged.json
printf 'Audit exit code: %s\n' "$?"
sudo .venv/bin/python -m linsba.cli audit --json > acceptance-evidence/root.json
printf 'Audit exit code: %s\n' "$?"
```

Expect audit exit codes 0, 1 or 2; do not use `set -e` to abort on legitimate audit
FAIL/UNKNOWN. Smoke success establishes report shape, not that the host is secure.
Keep evidence local and inspect/sanitize it before sharing; usernames and paths
are intentionally included, but hashes/private keys must not be present.

Record each UNKNOWN and its cause. Ubuntu may use `ssh.service` rather than
`sshd.service`; the CLI automatically checks `sshd` then `ssh`, and supports
`--ssh-service UNIT` to select an explicit unit. An unavailable unit must yield
UNKNOWN, not a fabricated PASS. To test a specific unit through the Python API,
explicitly collect it with `observe_service_state(service="ssh")` and pass it
as `ssh_service_observation` with `required_services=["ssh"]` to `run_audit()`.
Record that configuration difference in the acceptance evidence rather than
silently creating aliases on the guest.

## One-control-at-a-time acceptance matrix

For every row, capture a before report, change only the named condition on the
disposable VM, capture after, and restore the snapshot before the next experiment.
Record expected status, actual status, exit code and explanation. A test using
fixture paths must be labelled fixture-path validation, not default-host validation.
Use distro documentation and the local console for service/MAC/firewall changes;
the auditor must never apply them. Do not weaken root authentication or permissions
on real /etc/passwd, /etc/shadow or /tmp merely to obtain a screenshot.

| Control | Acceptance evidence to obtain |
|---|---|
| AUTH-001 | Real passwd identity inventory; duplicate UID-0 behavior from the existing controlled fixture, never an added administrative account on the primary lab |
| AUTH-002 | Aging of a disposable unprivileged test account, within and outside 1/90-day thresholds |
| AUTH-003 | Same test account with inactivity within/outside 30 days |
| AUTH-004 | Actual root metadata/lock state; injected locked/unlocked fixture for negative coverage without weakening root |
| SSH-001/002 | Copy sshd_config to a fixture path; explicit global values, conditional-only values, late Match overrides and Includes; ambiguous scope must be UNKNOWN |
| SSH-003 | Actual config metadata plus regular-file, directory, FIFO and symlink evidence using disposable test objects |
| SSH-004 | Actual distribution SSH unit and unavailable-unit/permission-denied evidence |
| SERVICE-001 | Real required unit in active/inactive state on the clone; verify it shares the SSH snapshot |
| SERVICE-002 | Deliberately provisioned harmless test service used via prohibited_services configuration; do not install insecure legacy daemons merely to demonstrate the check |
| SERVICE-003 | auditd runtime and UnitFileState; respect RHEL manual-stop/restart restrictions; unsupported dependency-based boot state remains UNKNOWN |
| FW-001 | Ubuntu UFW/nft and RHEL firewalld running/inactive/error observations through the local console; no claim of rule effectiveness |
| SELINUX-001/002 | RHEL SELinux enforcing/permissive observations; Ubuntu AppArmor loaded profile modes; distinguish enabled framework from profile/process coverage |
| FILE-001/002 | Default real file metadata read-only, plus fixture paths with secure/insecure permission bits and root/shadow ownership |
| FILE-003 | Root-owned disposable directories selected with --temp-paths, with and without sticky bit; default /tmp and /var/tmp read-only |

### Example: safe real-filesystem permission test using fixture paths

Run only on the disposable VM. These files contain synthetic accounts and hashes:

```sh
sudo install -d -m 0755 /var/tmp/linsba-acceptance
sudo install -m 0644 tests/fixtures/passwd_valid.txt /var/tmp/linsba-acceptance/passwd
sudo install -m 0600 tests/fixtures/shadow_valid.txt /var/tmp/linsba-acceptance/shadow
sudo .venv/bin/python -m linsba.cli audit --json \
  --passwd-path /var/tmp/linsba-acceptance/passwd \
  --shadow-path /var/tmp/linsba-acceptance/shadow
sudo chmod 0666 /var/tmp/linsba-acceptance/passwd
# Repeat the same audit: FILE-001 must FAIL. Other controls may legitimately differ.
sudo chmod 0644 /var/tmp/linsba-acceptance/passwd
sudo install -d -m 1777 /var/tmp/linsba-acceptance/tmp
sudo .venv/bin/python -m linsba.cli audit --json --temp-paths /var/tmp/linsba-acceptance/tmp
sudo chmod -t /var/tmp/linsba-acceptance/tmp
# Repeat the temp-path audit: FILE-003 must FAIL. Restore the VM snapshot afterwards.
```

SSH configuration reads reject nonregular descriptors without blocking; FIFOs and
directories cannot be interpreted as configuration content. The Linux regression
suite checks FIFO rejection in a separate process with a deadline.

## Acceptance record (fill in, do not infer from CI)

For both distributions, record:

- OS release/kernel/Python/systemd versions, clone identity, snapshot, unit names.
- Test-suite result and installed-package smoke result.
- Root and unprivileged report/exit-code pairs.
- Per-control before/change/after/restore evidence, marking fixtures explicitly.
- Whether audit execution changed any host configuration (expected: no).
- Verification that JSON contains no test hashes, private keys or raw diagnostics.
- Remaining UNKNOWNs, unsupported features and untested scenarios.

Broad distribution acceptance is complete only when actual records exist. This
procedure and the Windows connectivity inventory alone do not satisfy that gate.
