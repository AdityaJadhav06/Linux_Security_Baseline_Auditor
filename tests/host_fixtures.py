"""Compliant host facts for tests focused on the earlier controls."""
from linsba.host_observations import FirewallObservation, MacObservation
from linsba.observations import FileMetadataObservation


def compliant_host():
    return dict(
        firewall_observations=[FirewallObservation('ufw', True)],
        mac_observations=[MacObservation('selinux', True, True)],
        passwd_metadata=FileMetadataObservation('/etc/passwd', 0, 0, 0o644, is_regular=True),
        shadow_metadata=FileMetadataObservation('/etc/shadow', 0, 0, 0o600, is_regular=True),
        temp_observations=[FileMetadataObservation(p, 0, 0, 0o1777, is_directory=True) for p in ('/tmp', '/var/tmp')],
    )
