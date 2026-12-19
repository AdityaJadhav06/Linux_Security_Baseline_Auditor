# LINSBA — Linux Security Baseline Auditor

A deterministic, read-only host-based security auditor that evaluates Linux
systems against an explicit baseline policy and produces evidence-backed
findings—with **no runtime dependencies** and **zero network calls**.

Built for Linux administrators, security engineers, and reviewers who want
transparent checks that never fabricate compliance: incomplete, unreadable, or
ambiguous evidence always reports `UNKNOWN`, never `PASS`.

> **Release:** `1.0.0` · **Python:** `3.9+` · **Controls:** `35` across 3
> profiles (`17` baseline / `23` kernel / `35` extended) · **Live VM tests:**
> `496` source tests passing on each guest (RHEL 10.3 and Ubuntu 24.04.5 LTS;
> see [docs/VM_1_0.md](docs/VM_1_0.md)) · **License:** see [LICENSE](LICENSE).

---

## Why LINSBA

- **Read-only by design**: Collects facts without modifying system files,
  services, firewall rules, or kernel settings.
- **Fact/policy separation**: Observation modules gather minimal system facts;
  pure policy modules evaluate them against explicit rules for straightforward
  testing and review.
- **Zero-dependency Python 3.9+**: Runs directly from a checkout or offline
  wheel using only the standard library.
- **Evidence without secret leakage**: Excludes password hashes, shadow file
  contents, unrelated SSH keys/config, PIDs, environments, and raw stderr.
- **Offline reporting & comparison**: Outputs text, JSON, and CSP-restricted
  offline HTML reports, and diffs full JSON reports with `linsba compare`.
- **Hardened boundaries**: Strict RFC 8259 JSON parsing, bounded regular-file
  reads and subprocess capture, per-field terminal sanitization, HTML escaping,
  and exclusive `-o FILE` writes (see
  [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md)).

---

## Quick Start (from Checkout)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .

linsba --version
linsba audit --policy examples/server-policy.json --summary
```

An audit can save a valid report and still exit `1` or `2`, so run commands
separately rather than chaining with `&&`:

```bash
linsba audit --policy examples/server-policy.json -o before.json
# After applying and verifying approved host changes separately:
linsba audit --policy examples/server-policy.json -o after.json
linsba compare before.json after.json
linsba compare before.json after.json -o comparison.html
```

To customize a policy first, export the bundled version 1 example (never
overwrites an existing file):

```bash
linsba example-policy -o ./server-policy.json
```

For offline wheel installation (`venv` or `pipx`), `.tar.gz` notes, and
SHA-256 verification, see [docs/INSTALL.md](docs/INSTALL.md).

---

## Offline Demo (No Host Changes)

Run the reproducible fixture demo from a source checkout with Python 3.9+. It
uses synthetic observations only and never touches host security settings.

```bash
# Stdout demo (two JSON lines: before FAIL, after PASS for FILE-001)
python scripts/demo_audit.py

# Write a full offline bundle into a new directory
python scripts/demo_audit.py --output-dir ./demo-artifacts

# Compare the generated JSON reports offline
python -m linsba compare ./demo-artifacts/before.json ./demo-artifacts/after.json
```

`--output-dir` refuses existing directories or invalid paths, uses LINSBA's
exclusive writer (`save_report`) and comparison APIs (`load_report`, `compare`,
`render_comparison`), cleans up on error, and writes:

- `before.json` — synthetic insecure state (`FILE-001` fails on mode `0666`)
- `after.json` — synthetic hardened state (`FILE-001` passes on mode `0644`)
- `comparison.html` — offline HTML comparison showing `FILE-001` as `resolved`

The demo also runs in isolated mode (`python -I scripts/demo_audit.py`). Unlike
the fixture demo, CLI overrides (`--passwd-path`, `--shadow-path`,
`--sshd-config-path`) replace only those file sources while still querying live
service, firewall, MAC, and directory state.

---

## Core Architectural Model

```text
Linux Host
    ↓
Observe system state    (observations.py: collects facts without judging)
    ↓
Evaluate against policy (policies.py: tests facts against baseline rules)
    ↓
Generate finding        (models.py: structured Finding objects)
    ↓
Explain evidence        (never leaks password hashes or unrelated secrets)
    ↓
Text / JSON / HTML      (reporting.py, comparison.py, and cli.py)
```

### Finding States

- `PASS`: Conclusively verified to meet the policy requirement.
- `WARN`: Conclusively verified to be in an ambiguous or non-recommended state.
- `FAIL`: Conclusively verified to violate the security policy.
- `UNKNOWN`: Insufficient evidence, missing files, permission errors, or malformed inputs.
- `ERROR`: Unexpected execution or runtime failure.

> **Key Rule: Unable to verify ≠ secure.** Incomplete or unparseable data
> always produces `UNKNOWN`, never a false `PASS`.

---

## Implemented Controls

The default baseline runs **17 controls**. Optional profiles expand coverage
to **23** (`--include-kernel`) or **35** (`--extended`).

### Baseline (17 Controls)

| ID | Area | Control |
|---|---|---|
| AUTH-001 | Authentication | UID 0 accounts |
| AUTH-002 | Authentication | Password aging |
| AUTH-003 | Authentication | Account inactivity |
| AUTH-004 | Authentication | Root account state and locked password |
| SSH-001 | SSH Configuration | Root SSH login |
| SSH-002 | SSH Configuration | SSH password authentication |
| SSH-003 | SSH Configuration | SSH configuration file permissions and ownership |
| SSH-004 | SSH Service State | SSH service running |
| SERVICE-001 | Service Management | Required services running |
| SERVICE-002 | Service Management | Prohibited services inactive |
| SERVICE-003 | Service Management | `auditd` running and persistently enabled |
| FW-001 | Firewall | Supported host firewall active |
| SELINUX-001 | MAC | SELinux or AppArmor enabled |
| SELINUX-002 | MAC | SELinux or AppArmor enforcing |
| FILE-001 | Files | `passwd` ownership and permissions |
| FILE-002 | Files | `shadow` ownership and permissions |
| FILE-003 | Files | Temporary directory ownership and sticky bit |

### Optional Kernel Checks (+6 = 23 Controls)

Enable with `--include-kernel` (or `run_audit(include_kernel=True)`), or run
only kernel settings with `--category kernel`:

| ID | Runtime setting | Accepted values |
|---|---|---|
| KERNEL-001 | `kernel.randomize_va_space` | `2` |
| KERNEL-002 | `kernel.kptr_restrict` | `1` or `2` |
| KERNEL-003 | `kernel.dmesg_restrict` | `1` |
| KERNEL-004 | `fs.protected_symlinks` | `1` |
| KERNEL-005 | `fs.protected_hardlinks` | `1` |
| KERNEL-006 | `fs.protected_regular` | `1` or `2` |

### Extended Profile (+12 = 35 Controls)

Enable with `--extended` (or `run_audit(extended=True)`). Use `--category net`
to read only the six IPv4 sysctls:

| ID | Setting or file | LINSBA policy |
|---|---|---|
| KERNEL-007 | `fs.protected_fifos` | `1` or `2` |
| KERNEL-008 | `fs.suid_dumpable` | `0` or `2` |
| KERNEL-009 | `kernel.yama.ptrace_scope` | `1`, `2`, or `3` |
| KERNEL-010 | `kernel.unprivileged_bpf_disabled` | `1` or `2` |
| NET-001 | `net.ipv4.ip_forward` | `0` on non-routers |
| NET-002 | `net.ipv4.icmp_echo_ignore_broadcasts` | `1` |
| NET-003 | `net.ipv4.icmp_ignore_bogus_error_responses` | `1` |
| NET-004 | `net.ipv4.tcp_syncookies` | `1` or `2` |
| NET-005 | `net.ipv4.conf.default.accept_redirects` | `0` |
| NET-006 | `net.ipv4.conf.default.send_redirects` | `0` |
| FILE-004 | `/etc/group` | `root:root` regular file, mode subset of `0644` |
| FILE-005 | `/etc/gshadow` | `root:root` or `root:shadow` regular file, mode subset of `0640` |

`NET-005` and `NET-006` inspect defaults for new interfaces; existing
interfaces can differ. Forwarding may be intentional on routers, container
hosts, and VPN gateways. See the Linux
[kernel sysctl docs](https://docs.kernel.org/admin-guide/sysctl/kernel.html),
[filesystem sysctl docs](https://docs.kernel.org/admin-guide/sysctl/fs.html),
[IP sysctl reference](https://docs.kernel.org/networking/ip-sysctl.html), and
[Yama documentation](https://docs.kernel.org/admin-guide/LSM/Yama.html).

---

## Validation Snapshot (1.0.0)

Live validation on disposable x86-64 **RHEL 10.3** and **Ubuntu 24.04.5 LTS**
VMware guests (full record in [docs/VM_1_0.md](docs/VM_1_0.md)):

- **496 source tests** passed on each guest, along with the offline fixture demo.
- Unpacked wheel ran from outside the checkout as both `root` and `nobody`
  (`UID 65534`), covering `example-policy`, all four audit profiles (default,
  kernel, extended, policy), and mode-`0600` HTML output.
- Controlled before/after transitions verified 16 sysctls (`KERNEL-001`..`010`,
  `NET-001`..`006`), `FILE-003`..`005`, 20 synthetic fixture cases, SSH/service
  units, `auditd` boot enablement, `firewalld`/UFW, SELinux enforcement, and an
  AppArmor profile transition.

These results cover the two tested images and controlled cases; they do not
claim full compatibility across all distributions, SSH configurations, or
privilege combinations.

---

## Exit Codes

| Command | `0` | `1` | `2` |
|---|---|---|---|
| `linsba audit` | All findings are `PASS` or `WARN` | At least one finding is `FAIL` | `UNKNOWN` or `ERROR` with no `FAIL`, or CLI/input/output error |
| `linsba compare` | No current `FAIL`, no `UNKNOWN`/`ERROR`, and no `added`/`removed` targets | At least one current `FAIL` | No current `FAIL`, with incomplete evidence (`UNKNOWN`/`ERROR`) or changed coverage (`added`/`removed`), or CLI/input/output error |
| `linsba example-policy` | Policy printed or written successfully | Not used | Bundled policy unavailable or output error (including existing file) |

`linsba audit` and `linsba compare` still exit `1` or `2` as documented even
when `-o FILE` succeeds; a report write failure always exits `2` with a
diagnostic on stderr.

---

## CLI Usage & Options

### Versioned Policies (`version: 1`)

Only integer `version: 1` is required. Omitted fields keep defaults:

| Field | Allowed values | Default |
|---|---|---|
| `profile` | `baseline`, `kernel`, `extended` | `baseline` (17 controls) |
| `min_days` | `0` to `max_days` | `1` |
| `max_days` | `1` to `99999` | `90` |
| `max_inactive_days` | `0` to `99999` after password expiry | `30` |
| `require_services` | up to 32 extra bare systemd service names | SSH remains required |
| `prohibit_services` | up to 32 extra bare systemd service names | existing prohibitions remain |

Policy files must be regular UTF-8 JSON files up to 64 KiB. Unknown fields,
repeated keys, non-standard JSON constants (`NaN`/`Infinity`), conflicting
services, and malformed values stop the audit with exit `2` before collection.
Policy runs attach a SHA-256 identifier derived from normalized policy settings
and `--uid-min`; `compare` rejects mismatched identifiers and mixing tagged
with untagged reports.

### Reporting & Output Options

```bash
linsba audit --summary
linsba audit --category ssh --only-failed
linsba audit --format html -o audit.html
linsba audit --format json -o findings.json
linsba audit --no-color
linsba audit --temp-paths /srv/tmp /srv/cache --json
linsba compare before.json after.json --json
```

Use full, unfiltered JSON audit arrays produced with the same policy and
options for `linsba compare` (do not pass `--summary` or `--only-failed`
outputs).

- `--category`: `auth`, `ssh`, `service`, `fw`, `selinux` (includes AppArmor), `file`, `kernel`, or `net`
- `--only-failed`: show `FAIL` rows only while keeping the selected scope's totals and exit code
- `--summary`: replace rows with totals (mutually exclusive with `--only-failed`)
- `--format {text,json,html}` / `--json`: defaults to suffix inference (`.json`, `.html`) or `text`
- `-o FILE` / `--output FILE`: exclusively creates a new UTF-8 file (never overwrites; empty `-o ""` exits `2`)
- `--no-color`: disables ANSI colors (also disabled when `NO_COLOR` is set or output is non-TTY / written to a file)
- `--passwd-path`, `--shadow-path`, `--sshd-config-path`: override account/SSH file paths
- `--uid-min INT`: configurable UID threshold for `AUTH-002`/`AUTH-003` (default: `1000`)
- `--temp-paths PATH [PATH ...]`: temporary directories for `FILE-003` (default: `/tmp /var/tmp`)
- `--ssh-service UNIT`: override SSH service unit (default: detect `sshd`, then `ssh`)

HTML audit and comparison reports open completely offline with a restrictive
Content-Security-Policy (`default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'`).

### Development Testing

```bash
python -m pip install -e ".[dev]"
python -m unittest discover tests -v
pytest -v
```

---

## Limitations

- **Custom baseline, not certification**: LINSBA is a custom baseline auditor,
  not a full CIS benchmark or vulnerability scanner. No production-readiness
  claim is made.
- **VM validation scope**: Live v1.0.0 validation is recorded in
  [docs/VM_1_0.md](docs/VM_1_0.md), with historic runs preserved in
  [docs/VM_RESULTS.md](docs/VM_RESULTS.md),
  [docs/RHEL10_VALIDATION.md](docs/RHEL10_VALIDATION.md), and
  [docs/CONTROL_TRANSITIONS.md](docs/CONTROL_TRANSITIONS.md). Full
  one-control-at-a-time validation across all privilege levels and distro
  variants remains open.
- **Local-host trust**: Observations rely on local kernel APIs, files, and
  binaries. A compromised host or rootkit can falsify results.
- **Account classification**: `AUTH-002`/`AUTH-003` use `--uid-min` (default
  `1000`) rather than parsing `/etc/login.defs`.
- **SSH configuration scope**: `SSH-001`/`SSH-002` inspect the supplied
  `sshd_config` file without resolving `Include` or conditional `Match`
  overrides; unresolved scope or missing directives produce `UNKNOWN`.
  `SSH-003` inspects `os.lstat()` metadata only and treats symlinks as
  `UNKNOWN`.
- **Service, firewall, and MAC scope**: `SSH-004`/`SERVICE-001` check runtime
  `active/running` state. `SERVICE-002` checks runtime inactivity for `telnet`,
  `rsh`, `rlogin`, `ypbind`, and `tftp` (plus policy additions), not socket
  activation, aliases, or package installation. `SERVICE-003` requires `auditd`
  to be `active/running` and `UnitFileState=enabled` (`static`/`indirect`/
  `alias`/`generated` yield `UNKNOWN`). `FW-001` checks active firewall runtime
  interfaces (UFW, firewalld, nftables), not rule effectiveness.
  `SELINUX-001`/`SELINUX-002` inspect runtime MAC state without retaining
  profile names.
- **Kernel checks**: Evaluate running sysctl values only; reboot persistence
  requires separate verification.
- **Comparison scope**: `linsba compare` tracks status and target-set
  transitions across full reports (up to 32 MiB each), not evidence text
  changes within the same status. Only `FAIL` → `PASS` counts as `resolved`.
- **No host identity or cryptographic signing**: Saved reports and policy
  fingerprints do not authenticate host identity or author provenance;
  `SHA256SUMS.txt` checks integrity only.
- **POSIX hard-link requirement**: Exclusive `-o FILE` publishing uses
  `os.link()` on POSIX and requires a filesystem that supports hard links.
- **Command capture bounds**: Service queries are bounded to 16 KiB stdout and
  firewall queries to 1 MiB stdout with a 5-second deadline and discarded
  stderr; errors, invalid UTF-8, or overflow yield `UNKNOWN`.

---

## Privacy

- **Read-only, zero-network**: LINSBA does not modify host configuration, send
  telemetry, or make network calls.
- **Evidence minimization**: Password hashes, shadow file contents, unrelated
  SSH keys/configuration, raw subprocess objects, PIDs, environments, inode
  numbers, device IDs, epoch timestamps, and stderr diagnostics are excluded from
  findings.
- **Keep real reports private**: Audit JSON, text, and HTML outputs
  intentionally contain account names, service names, and filesystem paths.
  Store real host reports privately and inspect them before sharing.
- **Synthetic demo outputs**: `scripts/demo_audit.py` (including
  `--output-dir`) emits synthetic fixture facts only and contains no real host
  data.

---

## Documentation

- [RELEASE_NOTES.md](RELEASE_NOTES.md) — GitHub release notes for 1.0.0
- [CHANGELOG.md](CHANGELOG.md) — 1.0.0 changes and prior milestones
- [SECURITY.md](SECURITY.md) — vulnerability reporting and security boundaries
- [docs/VM_1_0.md](docs/VM_1_0.md) — v1.0.0 live RHEL 10.3 and Ubuntu 24.04.5 LTS validation
- [docs/INSTALL.md](docs/INSTALL.md) — offline `venv`, `pipx`, and SHA-256 verification
- [docs/BASELINE.md](docs/BASELINE.md) — exact 17-control MVP policy rules
- [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) — v0.9.0 security hardening record
- [docs/SCOPE.md](docs/SCOPE.md) — approved MVP scope and validation gates
- [docs/VALIDATION.md](docs/VALIDATION.md) — CI and lab validation steps
- [docs/VM_ACCEPTANCE.md](docs/VM_ACCEPTANCE.md) — disposable VM acceptance procedure
- [docs/VM_RESULTS.md](docs/VM_RESULTS.md) — historic v0.5.0/v0.6.0 VMware results
- [docs/RHEL10_VALIDATION.md](docs/RHEL10_VALIDATION.md) — historic RHEL 10.3 clone results
- [docs/CONTROL_TRANSITIONS.md](docs/CONTROL_TRANSITIONS.md) — historic v0.6.0 transition results

---

## License

See [LICENSE](LICENSE) for current license terms.
