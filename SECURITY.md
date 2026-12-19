# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Please **do not** disclose suspected vulnerabilities in public issues, pull
requests, or discussions.

To report a security issue privately:

1. Check the repository's **Security** tab on GitHub to see whether private
   vulnerability reporting is available and submit the report there if it is.
2. If private vulnerability reporting is not enabled, contact the repository
   maintainer directly through a private channel (do not post exploit details
   or sensitive data publicly) to arrange a private disclosure.

Please include only what is needed to reproduce and assess the issue:

- Affected version or commit, OS/distribution, and Python version
- Minimal reproduction steps (prefer synthetic fixtures over real host files)
- Expected vs. actual behavior and potential impact

**Never include** real `/etc/shadow` hashes, private keys, credentials, tokens,
or unredacted host audit reports in any security report.

## Security Boundaries and Design

- **Read-only, zero-network**: LINSBA does not modify host configuration, send
  telemetry, or make network calls.
- **No runtime dependencies**: Uses the Python 3.9+ standard library only.
- **Conservative failure mode**: Incomplete, unreadable, or ambiguous evidence
  reports `UNKNOWN` rather than `PASS`.
- **Input/output hardening**: Strict RFC 8259 JSON parsing, bounded regular-file
  reads and subprocess capture (no shell, stderr discarded), per-field terminal
  sanitization, CSP-restricted offline HTML, and exclusive `-o FILE` creation.
  See [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) for details.
- **Known limits**: LINSBA relies on local kernel/userspace interfaces (a
  compromised host can falsify evidence) and does not provide host identity
  authentication or GPG/Sigstore signing in `1.0.0`.

See [LICENSE](LICENSE) for license terms.
