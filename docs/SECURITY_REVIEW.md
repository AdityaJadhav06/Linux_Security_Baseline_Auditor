# Security Review and Hardening (v0.9.0)

This document records the security boundaries, defensive fixes, remaining
limitations, and reproducible verification commands for LINSBA v0.9.0.
No test results are asserted here; run the checks below in your target
environment or CI to verify changes.

## Scope and Compatibility

The v0.9.0 review focused on four untrusted-input and output boundaries:

1. JSON policy and report parsing (`linsba/json_input.py`, `linsba/cli.py`)
2. Offline report comparison (`linsba/comparison.py`)
3. Terminal and HTML rendering (`linsba/reporting.py`, `linsba/comparison.py`)
4. Exclusive file writes (`linsba/reporting.py`, `linsba/cli.py`)

All fixes are intended to preserve existing valid report formats (including
legacy reports that omit optional `remediation` or `policy_id` fields), CLI
flags and exit codes, Python 3.9+ compatibility, and zero runtime dependencies;
confirm compatibility in your target environment or CI.

## Security Boundaries

- **Read-only observation**: Audits inspect host state and never remediate or
  modify system files or services. Subprocess capture (`linsba/commands.py`)
  runs without a shell, applies a timeout and bounded stdout limit, and
  discards stderr.
- **Evidence minimization**: Shadow hashes, unrelated SSH secrets, raw command
  objects, and stderr diagnostics are excluded from findings.
- **Bounded, regular JSON inputs**: `read_json()` opens inputs non-blockingly,
  verifies the descriptor refers to a regular file, enforces byte limits
  (64 KiB for policies, 32 MiB per report in `compare`), rejects duplicate JSON
  object keys recursively, and handles `RecursionError` and decode failures.
- **Policy isolation**: Policy v1 files only accept allowlisted keys, typed
  bounds, and bare systemd unit names. `compare` rejects mismatched policy
  identifiers and mixing tagged and untagged reports.
- **Offline HTML reports**: Both audit and comparison HTML reports ship with a
  restrictive Content-Security-Policy (`default-src 'none'; style-src
  'unsafe-inline'; base-uri 'none'; form-action 'none'`).
- **Exclusive file publishing**: `-o/--output` publishes new owner-only files
  without replacing existing paths (`os.link()` on POSIX, `os.rename()` on
  Windows) and removes temporary files on error.

## Fixes in v0.9.0

1. **Strict RFC 8259 JSON parsing and descriptor ownership**
   - `linsba/json_input.py`: Rejects non-standard JSON constants (`NaN`,
     `Infinity`, `-Infinity`) via `parse_constant` without echoing raw input,
     and opens files via built-in `open(path, "rb", opener=...)` with an opener
     that ORs in `os.O_NONBLOCK` (where supported) so Python owns the file
     descriptor lifetime throughout without manual `os.fdopen()` / `os.close()`
     handling.
   - `linsba/cli.py` and `linsba/comparison.py`: Pass `allow_nan=False` to
     `json.dumps()` so LINSBA never emits non-standard JSON.

2. **Complete comparison report validation and safe rendering**
   - `linsba/comparison.py`: `load_report()` now validates optional
     `remediation` (string or `None`), validates optional `policy_id`
     (64-character lowercase hex string or `None`), and checks UTF-8
     encodability across `target`, `title`, `observed`, `expected`, `evidence`,
     and `remediation` to reject unpaired UTF-16 surrogates early.
   - `linsba/comparison.py`: `render_comparison()` rejects unknown output
     formats with `ValueError` instead of silently falling back to HTML,
     applies `html.escape()` to all interpolated HTML values, aligns its CSP
     with audit HTML reports by adding `form-action 'none'`, and applies
     `terminal_text()` to all interpolated text comparison fields.

3. **Prevent terminal line spoofing and harden HTML escaping**
   - `linsba/reporting.py`: `format_human_readable()` now sanitizes each
     finding field individually with `terminal_text()` instead of calling
     `finding.to_human_readable().split("\n")`, preventing embedded newlines
     in untrusted fields from forging `[PASS]` or `Remediation:` lines.
     Non-printable characters, ANSI/C1 escapes, and Unicode bidi format
     characters remain escaped.
   - `linsba/reporting.py`: Applies defensive `escape(str(...))` for
     `control_id`, `title`, and `__version__` in HTML output.

4. **Safe file write pre-validation and empty `-o` rejection**
   - `linsba/reporting.py`: `save_report()` validates the destination path
     (rejecting non-string paths, empty strings, embedded NUL bytes, trailing
     path separators, and raw final `.`/`..` components via `os.path.basename()`
     before `Path` normalization, such as `missing-name/.` or
     `missing-name/..`), validates text content and
     encodes UTF-8 before creating a temporary file, and fails fast with
     `FileExistsError` via `os.path.lexists()` before touching the parent
     directory (covering existing files, directories, and dangling symlinks).
     Atomic exclusive publication (`os.link` / `os.rename`) remains in place to
     prevent TOCTOU overwrites.
   - `linsba/cli.py`: Checks `args.output is not None` (and `is None` for
     color detection) so `-o ""` fails with exit code `2` instead of silently
     writing to stdout.

## Remaining Limitations

- **Local host trust**: Observations rely on local kernel and userspace
  interfaces; a compromised host or rootkit can falsify results.
- **No host identity or cryptographic signing**: Saved reports and policy
  fingerprints do not authenticate the audited host or author identity, and
  `SHA256SUMS.txt` provides integrity checks rather than GPG/Sigstore signing.
- **Hard-link requirement on POSIX**: Exclusive output via `os.link()` requires
  a filesystem that supports hard links.
- **Symlinked input paths**: `read_json()` intentionally allows symlinks that
  resolve to regular files (rejecting non-regular targets such as FIFOs,
  sockets, devices, and directories via `O_NONBLOCK` where supported and
  `stat.S_ISREG()`, or via `os.open()` raising `OSError` on Windows).
  Operators should ensure input paths reside in trusted directories.
- **Comparison scope**: `compare` tracks status and target-set transitions, not
  evidence text changes within the same status.
- **Validation coverage**: Broader Linux distribution compatibility and
  one-control-at-a-time VM verification remain governed by
  [VALIDATION.md](VALIDATION.md) and [SCOPE.md](SCOPE.md).

## Reproducible Checks

Run from the repository root with Python 3.9 or newer (no runtime dependencies
required):

```bash
# Run the full unit test suite (including v0.9.0 regressions)
python -m unittest discover tests -v

# Or run with pytest (optional dev dependency)
pytest -v

# Run targeted v0.9.0 regression and packaging tests only
python -m unittest discover -s tests -p "test_v090_regressions.py" -v
python -m unittest discover -s tests -p "test_packaging.py" -v

# Verify syntax across the package and test modules without writing bytecode
python -B -c "import ast, pathlib; [ast.parse(p.read_text('utf-8'), str(p)) for p in (*pathlib.Path('linsba').glob('*.py'), *pathlib.Path('tests').glob('*.py'))]"

# Verify fixture demo runs cleanly in isolated mode
python -I scripts/demo_audit.py
```

After installing a built wheel into a virtual environment, verify the entry
point and bundled example policy outside the checkout (see
[INSTALL.md](INSTALL.md)):

```bash
cd "$(mktemp -d)" || exit 1
linsba --version
linsba example-policy
```
