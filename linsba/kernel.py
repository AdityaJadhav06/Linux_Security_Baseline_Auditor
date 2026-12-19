"""Read-only checks for the current Linux kernel settings."""
from pathlib import Path
import re
from typing import Optional

from linsba.models import Finding, FindingStatus


# ID, sysctl name, title, accepted values, documented range, potential impact
SETTINGS = (
    ("KERNEL-001", "kernel.randomize_va_space", "Full address space randomization", (2,), 2,
     "Predictable process memory locations can weaken exploit resistance."),
    ("KERNEL-002", "kernel.kptr_restrict", "Kernel pointer restrictions", (1, 2), 2,
     "Kernel addresses may be visible to unprivileged users."),
    ("KERNEL-003", "kernel.dmesg_restrict", "Restricted kernel log access", (1,), 1,
     "Unprivileged users may read sensitive kernel messages."),
    ("KERNEL-004", "fs.protected_symlinks", "Protected symbolic links", (1,), 1,
     "Unsafe symlink traversal can redirect file operations in shared directories."),
    ("KERNEL-005", "fs.protected_hardlinks", "Protected hard links", (1,), 1,
     "Users may create hard links to files they do not own."),
    ("KERNEL-006", "fs.protected_regular", "Protected regular files", (1, 2), 2,
     "Programs may open attacker-owned files in shared sticky directories."),
)


EXTRA_SETTINGS = (
    ("KERNEL-007", "fs.protected_fifos", "Protected FIFO creation", (1, 2), 2,
     "Programs may open another user's FIFO in a shared sticky directory."),
    ("KERNEL-008", "fs.suid_dumpable", "Restricted privileged core dumps", (0, 2), 2,
     "Privileged process memory may be exposed in readable core dumps."),
    ("KERNEL-009", "kernel.yama.ptrace_scope", "Restricted process tracing", (1, 2, 3), 3,
     "Processes running as the same user may inspect unrelated process memory."),
    ("KERNEL-010", "kernel.unprivileged_bpf_disabled", "Unprivileged BPF disabled", (1, 2), 2,
     "Unprivileged users may load BPF programs."),
)

NETWORK_SETTINGS = (
    ("NET-001", "net.ipv4.ip_forward", "IPv4 forwarding disabled on non-routers", (0,), 1,
     "A host may route packets between networks unexpectedly."),
    ("NET-002", "net.ipv4.icmp_echo_ignore_broadcasts", "Ignore broadcast ICMP echo", (1,), 1,
     "Broadcast requests may generate amplified traffic."),
    ("NET-003", "net.ipv4.icmp_ignore_bogus_error_responses", "Ignore bogus ICMP error responses", (1,), 1,
     "Invalid broadcast error responses may flood the kernel log."),
    ("NET-004", "net.ipv4.tcp_syncookies", "TCP SYN cookies available on backlog overflow", (1, 2), 2,
     "A full SYN backlog can prevent legitimate connections."),
    ("NET-005", "net.ipv4.conf.default.accept_redirects", "New interfaces default to ignoring IPv4 redirects", (0,), 1,
     "New interfaces may accept unwanted routing changes."),
    ("NET-006", "net.ipv4.conf.default.send_redirects", "New interfaces default to suppressing IPv4 redirects", (0,), 1,
     "New interfaces may send unexpected route advice."),
)


def read_setting(name: str) -> Optional[str]:
    path = Path("/proc/sys").joinpath(*name.split("."))
    try:
        with path.open(encoding="ascii") as stream:
            raw = stream.read(32)
            return raw if len(raw) < 32 else None
    except (OSError, UnicodeError):
        return None


def check_kernel(extended=False):
    return check_settings(SETTINGS + EXTRA_SETTINGS if extended else SETTINGS)


def check_settings(settings):
    findings = []
    for control, name, title, accepted, maximum, _ in settings:
        raw = read_setting(name)
        expected = " or ".join(map(str, accepted))
        value = raw.strip() if raw is not None else ""
        if not re.fullmatch("[0-9]", value) or int(value) > maximum:
            status = FindingStatus.UNKNOWN
            observed = "Missing, unreadable or unrecognized runtime value"
            remediation = f"Verify access to {name} and support for this setting."
        else:
            status = FindingStatus.PASS if int(value) in accepted else FindingStatus.FAIL
            observed = f"{name} = {value}"
            remediation = None
            if status == FindingStatus.FAIL:
                remediation = f"Review compatibility and set {name} to {expected} in the host sysctl policy."
                if control == "NET-001":
                    remediation = "Confirm the host is not a router, VPN or container gateway before disabling IPv4 forwarding."
                elif control == "KERNEL-010":
                    remediation = "Review BPF workloads before restricting unprivileged access. Mode 1 locks the restriction until reboot."
                elif control == "KERNEL-009":
                    remediation = "Review debugger requirements before restricting tracing. Mode 3 cannot be reversed until reboot."
        findings.append(Finding(control, title, status, f"{name} = {expected}", observed,
                                "/proc/sys/" + name.replace(".", "/"), remediation))
    return findings
