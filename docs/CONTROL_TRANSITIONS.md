# v0.6.0 live control transitions

The disposable RHEL 10.3 and Ubuntu 24.04.5 guests each ran all 12 cases. The CLI collected JSON before and after each change. Comparison verified resolved (FAIL to PASS) and new_failure (PASS to FAIL, reversing the same reports) for each target.

| Control | FAIL value | PASS value | RHEL restored | Ubuntu restored |
|---|---|---|---|---|
| FILE-004 | 0o744 | 0o644 | unmounted | unmounted |
| FILE-005 | 0o700 | 0o600 | unmounted | unmounted |
| KERNEL-007 | 0 | 1 | 1 | 1 |
| KERNEL-008 | 1 | 0 | 2 | 2 |
| KERNEL-009 | 0 | 1 | 0 | 1 |
| KERNEL-010 | 0 | 2 | 2 | 2 |
| NET-001 | 1 | 0 | 0 | 0 |
| NET-002 | 0 | 1 | 1 | 1 |
| NET-003 | 0 | 1 | 1 | 1 |
| NET-004 | 0 | 1 | 1 | 1 |
| NET-005 | 1 | 0 | 1 | 1 |
| NET-006 | 1 | 0 | 1 | 1 |

The network namespace isolated forwarding and redirect settings from guest interfaces. Kernel settings were temporary and read back after restoration. Group checks used root-owned synthetic files bind-mounted at /etc/group and /etc/gshadow in a private mount namespace. The executable bit triggered each file failure. Both mounts were removed. Original values can differ from the baseline.
