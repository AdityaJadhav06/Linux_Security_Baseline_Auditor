"""Collection and dependency injection for the remaining six baseline controls."""
from typing import List, Optional, Sequence

from linsba.host_observations import FirewallObservation, MacObservation, observe_firewalls, observe_mac
from linsba.host_policies import (evaluate_firewall_policy, evaluate_mac_policy,
                                  evaluate_system_file_policy, evaluate_temp_directory_policy)
from linsba.models import Finding
from linsba.observations import FileMetadataObservation, observe_file_metadata


def check_firewall(observations: Optional[Sequence[FirewallObservation]] = None) -> List[Finding]:
    """FW-001: collect firewall facts only when observations is None.

    Injected sequences, including an empty sequence, bypass live collection.
    Returns one finding across the supported firewall alternatives.
    """
    return [evaluate_firewall_policy(observe_firewalls() if observations is None else observations)]


def check_mac(observations: Optional[Sequence[MacObservation]] = None) -> List[Finding]:
    """SELINUX-001/002: evaluate enabled and enforcing state from shared facts.

    None collects live MAC facts once; an injected sequence bypasses collection.
    Returns separate enabled-state and enforcing-state findings.
    """
    facts = observe_mac() if observations is None else observations
    return [evaluate_mac_policy(facts), evaluate_mac_policy(facts, enforcing=True)]


def check_system_files(passwd_path: str = "/etc/passwd", shadow_path: str = "/etc/shadow",
                       passwd_metadata: Optional[FileMetadataObservation] = None,
                       shadow_metadata: Optional[FileMetadataObservation] = None,
                       shadow_gid: Optional[int] = None) -> List[Finding]:
    """FILE-001/002: inspect passwd and shadow ownership, type and mode.

    Paths apply to live collection for each omitted metadata observation.
    Injected metadata is evaluated directly. For injected shadow metadata with
    a non-root group, supply shadow_gid or group identity remains unverified.
    Live shadow collection resolves the host shadow group when needed.
    Returns one finding for each file in passwd, shadow order.
    """
    collect_shadow = shadow_metadata is None
    if passwd_metadata is None:
        passwd_metadata = observe_file_metadata(passwd_path)
    if shadow_metadata is None:
        shadow_metadata = observe_file_metadata(shadow_path)
    if collect_shadow and shadow_gid is None and shadow_metadata.gid not in (0, None):
        from linsba.observations import observe_shadow_group_gid
        shadow_gid = observe_shadow_group_gid()
    return [evaluate_system_file_policy(passwd_metadata),
            evaluate_system_file_policy(shadow_metadata, shadow=True, shadow_gid=shadow_gid)]


def check_group_files() -> List[Finding]:
    """Evaluate group databases using metadata alone."""
    from linsba.observations import observe_shadow_group_gid

    group = observe_file_metadata("/etc/group")
    private = observe_file_metadata("/etc/gshadow")
    gid = observe_shadow_group_gid() if private.gid not in (0, None) else None
    return [evaluate_system_file_policy(group, group_file=True),
            evaluate_system_file_policy(private, shadow=True, shadow_gid=gid, group_file=True)]


def check_temp_directories(paths: Sequence[str] = ("/tmp", "/var/tmp"),
                           observations: Optional[Sequence[FileMetadataObservation]] = None) -> List[Finding]:
    """FILE-003: check root ownership and sticky bit for each requested path.

    Deduplicate paths in first-seen order. None collects metadata for those
    paths; an injected sequence, even empty, bypasses collection. Missing
    injected paths remain UNKNOWN. Returns one finding per distinct path.
    """
    normalized = list(dict.fromkeys(paths))
    facts = [observe_file_metadata(p) for p in normalized] if observations is None else observations
    return evaluate_temp_directory_policy(facts, normalized)
