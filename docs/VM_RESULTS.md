# VMware validation for v0.5.0 and v0.6.0

Both runs used disposable x86_64 guests and the v0.5.0 and v0.6.0 source archives. The guest ran the CLI as root.

| Guest | v0.5.0 tests | v0.6.0 tests | New controls passing | New controls failing | Unverified |
|---|---:|---:|---:|---|---|
| RHEL 10.3 | 453 | 459 | 9 | KERNEL-009, NET-005, NET-006 | None |
| Ubuntu 24.04.5 | 453 | 459 | 10 | NET-005, NET-006 | None |

## Comparison procedure

Create a root-owned test directory inside a private temporary workspace. Run
`linsba audit --category file --temp-paths PATH -o weak.json` at mode 0700.
Repeat at 1700 for fixed.json, then remove the empty directory and repeat for
missing.json. Use the same absolute PATH each time. Keep reports outside PATH.

| Before | After | Expected FILE-003 outcome | Exit |
|---|---|---|---:|
| weak | fixed | resolved | 0 |
| fixed | weak | new_failure | 1 |
| weak | weak | persistent_failure | 1 |
| weak | missing | newly_unverifiable | 2 |

All four cases passed on both versions and guests. The harness checked text
and JSON outcomes, the HTML control ID and mode 0600 on comparison files.

## Extended profile

The v0.6.0 runs verified 17, 23 and 35 distinct controls in the default,
kernel and extended reports. The extended HTML reported 35 controls.
Comparing the 23-control audit with the extended audit added 12 findings.
These are runtime observations of the guest images. No sysctls or group
databases were modified. NET-005 and NET-006 describe new-interface defaults.
The tests cover selected live transitions and do not exhaust every policy
branch or privilege level.
