# LINSBA 1.0.0

LINSBA (**Linux Security Baseline Auditor**) is a deterministic, read-only
host-based security auditor for Linux (`Python 3.9+`, zero runtime
dependencies, no network calls). Incomplete or ambiguous evidence always yields
`UNKNOWN`, never a false `PASS`.

## Highlights

- **35 implemented controls across 3 profiles**:
  - Default baseline: **17 controls** (`AUTH-001`..`004`, `SSH-001`..`004`,
    `SERVICE-001`..`003`, `FW-001`, `SELINUX-001`..`002`, `FILE-001`..`003`)
  - `--include-kernel`: **23 controls** (`+ KERNEL-001`..`006`)
  - `--extended`: **35 controls** (`+ KERNEL-007`..`010`, `NET-001`..`006`,
    `FILE-004`..`005`)
- **Versioned policies (`version: 1`)**: Strict JSON policy loading with
  bundled `linsba example-policy` and SHA-256 policy identifiers.
- **Offline reporting and comparison**: Text, JSON, and CSP-restricted offline
  HTML reports, plus `linsba compare` for tracking status and target-set
  transitions across full JSON reports.
- **Reproducible fixture demo**: `scripts/demo_audit.py` now supports
  `--output-dir DIR` to write a synthetic `before.json`, `after.json`, and
  `comparison.html` bundle using LINSBA's exclusive writer and real comparison
  APIs (with cleanup on error).
- **Hardened I/O boundaries**: Carries forward v0.9.0 fixes for strict RFC 8259
  JSON parsing, bounded regular-file reads and subprocess capture, per-field
  terminal sanitization, HTML escaping, and validated exclusive writes (see
  [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md)).

## Validation Summary

Live validation on disposable x86-64 **RHEL 10.3** and **Ubuntu 24.04.5 LTS**
VMware guests (details in [docs/VM_1_0.md](docs/VM_1_0.md)):

- **496 source tests** passed on each guest, plus the offline fixture demo.
- Unpacked wheel verified from outside the checkout as both `root` and `nobody`
  (`UID 65534`), covering `example-policy`, four audit profiles, and
  mode-`0600` HTML output.
- Controlled before/after checks covered 16 sysctls (`KERNEL-001`..`010`,
  `NET-001`..`006`), `FILE-003`..`005`, 20 synthetic fixture cases, SSH and
  service unit transitions, `auditd` boot enablement, `firewalld`/UFW, SELinux
  enforcement, and an AppArmor profile transition.

## Release Artifacts & Installation

Expected artifacts (if attached to the release or workflow run):

- `linsba-1.0.0-py3-none-any.whl`
- `linsba-1.0.0.tar.gz`
- `SHA256SUMS.txt` (integrity check only; no GPG/Sigstore signing in `1.0.0`)

Packages are not published to PyPI in `1.0.0`. Verify checksums before
installing offline:

```bash
sha256sum -c SHA256SUMS.txt
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --no-index --no-deps ./linsba-1.0.0-py3-none-any.whl
linsba --version
```

Or install from a source checkout (`python -m pip install -e .`). See
[docs/INSTALL.md](docs/INSTALL.md) for `venv`, `pipx`, and `.tar.gz` steps.

## Limitations

- Custom baseline auditor, not a CIS benchmark certification or vulnerability
  scanner; no production-readiness claim is made.
- Live validation covers the two tested VM images and controlled cases; full
  one-control-at-a-time validation across all privilege levels and distro
  variants remains open.
- `SSH-001`/`SSH-002` do not resolve `Include` or conditional `Match`
  overrides and report `UNKNOWN` when scope cannot be established.
- Relies on local host interfaces; no host identity authentication or
  cryptographic report signing.

## Links & License

- [README.md](README.md) · [CHANGELOG.md](CHANGELOG.md) ·
  [SECURITY.md](SECURITY.md) · [docs/VM_1_0.md](docs/VM_1_0.md) ·
  [docs/INSTALL.md](docs/INSTALL.md)
- License: see [LICENSE](LICENSE).
