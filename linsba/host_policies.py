"""Pure policies for host firewall, mandatory access control, and file security."""
import stat
from typing import List, Optional, Sequence

from linsba.host_observations import FirewallObservation, MacObservation
from linsba.models import Finding, FindingStatus
from linsba.observations import FileMetadataObservation


def evaluate_firewall_policy(observations: Sequence[FirewallObservation]) -> Finding:
    supported = ("ufw", "firewalld", "nftables")
    facts = {}
    for obs in observations:
        if obs.backend in supported:
            facts.setdefault(obs.backend, obs)
    active = any(o.active is True and o.available and not o.error for o in facts.values())
    complete = (set(facts) == set(supported) and any(o.available for o in facts.values())
                and all(not o.error and (not o.available or o.active is not None) for o in facts.values()))
    if active:
        status = FindingStatus.PASS
        remediation = None
    elif complete:
        status = FindingStatus.FAIL
        remediation = "Configure an appropriate host firewall and verify its runtime state."
    else:
        status = FindingStatus.UNKNOWN
        remediation = "Verify access to all supported firewall status interfaces."
    details = {b: {"available": o.available, "active": o.active if not o.error else None}
               for b, o in facts.items()}
    return Finding("FW-001", "Host firewall active", status,
                   "At least one supported host firewall must be active.",
                   "A supported firewall is active." if active else "No supported firewall is verified active.",
                   f"Firewall runtime facts: {details}",
                   remediation, details)


def evaluate_mac_policy(observations: Sequence[MacObservation], enforcing: bool = False) -> Finding:
    facts = {}
    for obs in observations:
        if obs.backend in ("selinux", "apparmor"):
            facts.setdefault(obs.backend, obs)
    def verified(obs):
        return not obs.error and obs.enabled is True and (not enforcing or obs.enforcing is True)
    passing = any(verified(o) for o in facts.values())
    complete = (set(facts) == {"selinux", "apparmor"} and all(
        not o.error and o.enabled is not None and (not enforcing or o.enforcing is not None)
        for o in facts.values()))
    requirement = "enforcing" if enforcing else "enabled"
    if passing:
        status = FindingStatus.PASS
        remediation = None
    elif complete:
        status = FindingStatus.FAIL
        remediation = f"Configure SELinux or AppArmor to be {requirement} using distribution guidance."
    else:
        status = FindingStatus.UNKNOWN
        remediation = "Verify access to SELinux and AppArmor runtime interfaces."
    details = {b: {"enabled": o.enabled, "enforcing": o.enforcing if not o.error else None}
               for b, o in facts.items()}
    return Finding("SELINUX-002" if enforcing else "SELINUX-001", f"Mandatory access control {requirement}", status,
                   f"SELinux or AppArmor must be {requirement}.",
                   f"A supported MAC backend is {requirement}." if passing else f"No MAC backend verified {requirement}.",
                   f"MAC runtime facts: {details}", remediation, details)


def evaluate_system_file_policy(obs: FileMetadataObservation, shadow: bool = False,
                                shadow_gid: Optional[int] = None, *, group_file: bool = False) -> Finding:
    control = "FILE-002" if shadow else "FILE-001"
    if group_file:
        control = "FILE-005" if shadow else "FILE-004"
    path = obs.source
    expected = "Regular file owned by root, with mode a subset of 0640 and group root/shadow." if shadow else "Regular file owned by root:root, with mode a subset of 0644."
    status = FindingStatus.UNKNOWN
    remediation = "Verify file type, ownership, permissions and group identity."
    if (not obs.error and not obs.is_symlink and obs.is_regular is True
            and obs.uid is not None and obs.gid is not None and obs.mode is not None):
        mode_ok = obs.mode & ~(0o640 if shadow else 0o644) == 0
        group_known = not shadow or obs.gid == 0 or shadow_gid is not None
        group_ok = obs.gid in (0, shadow_gid) if shadow else obs.gid == 0
        if obs.uid != 0 or not mode_ok or (group_known and not group_ok):
            status = FindingStatus.FAIL
            remediation = "Review ownership and apply root:root with mode 0600." if shadow else "Review ownership and apply root:root with mode 0644."
        elif group_known:
            status = FindingStatus.PASS
            remediation = None
    details = {"source": path, "uid": obs.uid, "gid": obs.gid,
               "mode": f"{obs.mode:04o}" if obs.mode is not None else None}
    return Finding(control, f"System file security: {path}", status, expected,
                   f"Metadata evaluation: {status.value}.", f"File metadata: {details}", remediation, details)


def evaluate_temp_directory_policy(observations: Sequence[FileMetadataObservation],
                                   paths: Sequence[str] = ("/tmp", "/var/tmp")) -> List[Finding]:
    facts = {}
    for obs in observations:
        facts.setdefault(obs.source, obs)
    findings = []
    for path in dict.fromkeys(paths):
        obs = facts.get(path)
        complete = (obs is not None and not obs.error and not obs.is_symlink
                    and obs.is_directory is True and obs.mode is not None and obs.uid is not None)
        status = FindingStatus.UNKNOWN
        remediation = "Verify the directory and its ownership and mode without following symlinks."
        if complete:
            if obs.mode & stat.S_ISVTX and obs.uid == 0:
                status = FindingStatus.PASS
                remediation = None
            else:
                status = FindingStatus.FAIL
                remediation = "Review directory ownership and set the sticky bit (chmod +t)."
        details = {"source": path, "uid": obs.uid if obs else None,
                   "mode": f"{obs.mode:04o}" if obs and obs.mode is not None else None}
        findings.append(Finding("FILE-003", f"Temporary directory sticky bit: {path}", status,
                                "Temporary directory must be owned by root and have its sticky bit set.",
                                f"Directory evaluation: {status.value}.", f"Directory metadata: {details}",
                                remediation, details))
    return findings
