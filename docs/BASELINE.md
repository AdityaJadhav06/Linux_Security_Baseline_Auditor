# LINSBA MVP baseline

This is a custom 17-control baseline, not a CIS certification or vulnerability scanner.
The tool is read-only. Suggested actions are text for an administrator to review.
Run on a Linux host; containers and restricted namespaces can hide evidence.
Use sufficient privileges to read shadow metadata, kernel security state and firewall state.

| Control | Passing evidence | Scope |
|---|---|---|
| AUTH-001 | Only root has UID 0 | Local passwd database |
| AUTH-002 | Regular accounts min age >=1, max age <=90 days | UID >=1000, configurable |
| AUTH-003 | Account inactivity <=30 days | Same regular-account scope |
| AUTH-004 | root exists, UID 0, password locked/disabled | No hashes retained |
| SSH-001 | Explicit global PermitRootLogin no, effective scope verified | Unresolved Includes/relevant Match directives yield UNKNOWN |
| SSH-002 | Explicit global PasswordAuthentication no, effective scope verified | Unresolved Includes/relevant Match directives yield UNKNOWN |
| SSH-003 | Regular root:root file, mode a subset of 0644 | Nonregular FAIL; unknown type/symlink UNKNOWN |
| SSH-004 | Selected SSH service active/running | systemd runtime |
| SERVICE-001 | Each configured required unit active/running | Default sshd |
| SERVICE-002 | Each prohibited unit inactive/failed | telnet, rsh, rlogin, ypbind, tftp |
| SERVICE-003 | auditd active/running and UnitFileState enabled | Persistent explicit enablement |
| FW-001 | ufw active, firewalld running, or nft input filtering with a drop policy or a reachable drop or reject rule | Runtime state, not rule effectiveness |
| SELINUX-001 | SELinux or AppArmor runtime enabled | Runtime evidence, not package inventory |
| SELINUX-002 | SELinux enforcing or nonempty AppArmor profiles all enforce/kill | No process coverage guarantee |
| FILE-001 | Regular file root:root, permissions a bitwise subset of 0644 | passwd path |
| FILE-002 | Regular file root:root/shadow, subset of 0640 | Host-resolved shadow GID |
| FILE-003 | Root-owned directories with sticky bit | /tmp and /var/tmp, one finding each |

Missing, unreadable, contradictory or unrecognized evidence is UNKNOWN.
Explicitly disabled MAC implementations fail when both alternatives are conclusively
disabled. Missing kernel interfaces do not establish disabled state unless the kernel
LSM inventory proves absence. An enabled AppArmor module with zero loaded profiles
does not satisfy enforcement. Partial/malformed profile listings do not pass.

Firewall alternatives: any conclusively active supported backend passes. If no backend
passes, missing/failed observations remain UNKNOWN. A complete query of all supported
backends with at least one tool available and all available backends inactive fails.
No installed supported firewall tools yields UNKNOWN. Standalone iptables-legacy rules
are outside this MVP. An nft chain with input hook establishes registration for inbound
filtering, not that its rules block anything or cover both IPv4 and IPv6.

Static, indirect, alias and generated auditd units require boot dependency analysis
outside this MVP. They yield UNKNOWN while running. Runtime-only enablement fails.
Prohibited-service absence is not inferred from a query error; sockets, aliases and
package removal are not checked. A stopped prohibited service may still start later.

FILE-003 checks sticky ownership protection; it does not scan all world-writable files
or enforce exact 01777 accessibility. A private root-owned directory with sticky bit
also passes. Non-directory and symlink paths yield UNKNOWN. FILE-001/002 use a bitmask,
not numeric mode ordering, and reject execute/special bits. Unknown shadow group
identity does not become a guessed fixed GID.

Live filesystem metadata is collected only on Linux. Other platforms yield UNKNOWN
for SSH-003 and FILE-001/002/003 without calling stat. Injected Linux metadata can be
evaluated on any platform. When shadow metadata is injected, callers must supply
`shadow_gid` for a non-root group; the check never consults the host group database
to fill missing injected evidence. Live shadow collection still resolves that group.

Counts differ: there are 17 distinct control IDs, but findings are emitted per account,
service and temporary directory. Exit 1 means at least one FAIL; otherwise UNKNOWN or
ERROR means exit 2; PASS/WARN only means exit 0. WARN does not mean verified compliance.

The observation modules retain minimal facts. Policies do no I/O. Checks support
injection, and CLI orchestration collects/report results. The host kernel and utilities
remain trusted; a compromised host can falsify evidence. No claim of production
readiness or complete distribution compatibility is made from unit tests alone.

## References used for runtime formats

- [systemctl](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [firewall-cmd](https://firewalld.org/documentation/man-pages/firewall-cmd.html)
- [UFW](https://wiki.ubuntu.com/UFW)
- [nftables chains](https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains)
- [AppArmor profile modes](https://www.apparmor.net/getting-started/confine-your-application/)
- [SELinux runtime state](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/)

## SSH evidence and command-capture boundaries

SSH-001/002 scan the entire supplied file. A target directive within a Match block
cannot establish its global or effective value, including overrides appearing after
both global directives. Match All is conservatively unresolved for target directives.
Unrelated conditional directives do not erase known target facts. Any unresolved
Include marks both target scopes unverified because it can introduce values or Match
context. Neither includes nor connection criteria are followed or guessed. These
cases return UNKNOWN with verification advice, even when a visible value says no.

SSH-003 requires explicit regular-file evidence: false means FAIL, unavailable type
means UNKNOWN, and symlinks remain UNKNOWN. Execute and special mode bits fail the
maximum 0644 permission mask. Injected metadata fixtures must specify is_regular.
Configuration reads check descriptor type before reading and use nonblocking open
for FIFOs; Linux symlinks are not followed for SSH source reads.

The CLI shares one SSH service runtime observation between SSH-004 and SERVICE-001. An
injected sshd observation in required-services facts is also reused when possible.

Command capture uses a five-second deadline and a stdout byte budget enforced during
reading: 16 KiB for systemctl properties and 1 MiB for firewall queries. Diagnostics
are sent directly to the null device, not accumulated. Overflow, invalid UTF-8,
timeouts and launch/read failures discard output and yield UNKNOWN observations.
The helper retains at most the byte budget plus one detection byte while reading;
it does not capture the whole result and check its length afterwards.
