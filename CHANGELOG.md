# Changelog

All notable changes to LINSBA are summarized here. See [LICENSE](LICENSE) for
license terms.

## 1.0.0

LINSBA `1.0.0` release: metadata, offline demonstration, live VM validation
record, and public-facing documentation. No audit semantics, CI workflow, or
license terms changed in this release.

### Added
- Optional `--output-dir DIR` flag for [scripts/demo_audit.py](scripts/demo_audit.py)
  to generate a reproducible offline portfolio bundle (`before.json`,
  `after.json`, and `comparison.html`) using the existing exclusive writer
  (`save_report`) and comparison APIs (`load_report`, `compare`,
  `render_comparison`). Refuses existing directories and invalid paths, cleans
  up on failure to avoid partial outputs, and preserves default stdout behavior.
- Focused regression tests for `demo_audit.py --output-dir` behavior and
  failure cleanup.
- This `CHANGELOG.md` (included in source distributions via `MANIFEST.in`).

### Changed
- Bumped package version metadata to `1.0.0` in `pyproject.toml`,
  `linsba/__init__.py`, and `tests/test_packaging.py`.
- Updated installation documentation ([docs/INSTALL.md](docs/INSTALL.md))
  for the `1.0.0` artifacts.
- Recorded live RHEL 10.3 and Ubuntu 24.04.5 LTS validation in
  [docs/VM_1_0.md](docs/VM_1_0.md) (496 source tests passing per guest,
  unpacked wheel execution as `root` and `nobody`, and controlled transitions).
- Polished [README.md](README.md) with purpose, checkout quickstart, fixture
  demo, accurate 35-control and 496-test summary, exit codes, limitations, and
  privacy guidance.
- Added [SECURITY.md](SECURITY.md) with private vulnerability disclosure
  guidance and [RELEASE_NOTES.md](RELEASE_NOTES.md) for the GitHub release.

### Prior Milestones (Preserved)
- **v0.9.0**: Security hardening for strict RFC 8259 JSON parsing, comparison
  report validation and escaping, per-field terminal sanitization, and
  pre-validated exclusive writes (see [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md)).
- **v0.7.0**: Versioned JSON policies (`version: 1`) with SHA-256 policy
  identifiers and bundled `example-policy` support.
- **v0.6.0**: Extended 35-control host profile (`KERNEL-007`..`010`,
  `NET-001`..`006`, `FILE-004`..`005`).
- **v0.5.0**: Offline audit comparison (`linsba compare`) in text, JSON, and HTML.
- **v0.4.0**: Optional runtime kernel checks (`KERNEL-001`..`006`).
- **MVP baseline**: 17 deterministic, read-only baseline controls with text,
  JSON, and offline HTML reporting.
