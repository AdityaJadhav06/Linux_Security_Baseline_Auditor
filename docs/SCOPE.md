# Approved MVP scope and release gates

The supplied LINSBA project handoff defines the 17-control MVP used here:

- SERVICE-003: auditd runtime and persistent boot enablement.
- FILE-003: sticky-bit protection on /tmp and /var/tmp.

Unexpected-listener detection and /etc/sudoers permissions are useful future
controls, but are not substitutes for these IDs in the supplied handoff. They
would require separately defined IDs and acceptance criteria. No controls have
been silently replaced in response to the later review's conflicting scope claim.

## Release state

See [LICENSE](../LICENSE) for current license terms.

Implemented controls, passing automated tests and CI do not establish production
readiness. Before advertising broad distribution compatibility, complete the
real-host acceptance matrix in VALIDATION.md on SELinux- and AppArmor-based
disposable VMs, including root/unprivileged runs and one-control-at-a-time
before/after evidence. The [v1.0.0 live validation](VM_1_0.md) and historic
[VMware results](VM_RESULTS.md) cover both distributions, comparison
transitions and extended profiles. The [earlier RHEL validation](RHEL10_VALIDATION.md)
includes privileged and unprivileged baselines. Full one-control-at-a-time
validation across all privilege levels and distro variants remains open.
