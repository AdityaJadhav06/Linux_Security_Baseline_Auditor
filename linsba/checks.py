from typing import List, Optional, Sequence
from linsba.models import Finding
from linsba.observations import (
    CorrelationResult,
    FileMetadataObservation,
    PasswdObservation,
    ServiceStateObservation,
    ServiceBootObservation,
    observe_service_boot,
    ShadowObservation,
    SshdConfigObservation,
    correlate_accounts,
    observe_file_metadata,
    observe_passwd,
    observe_service_state,
    observe_shadow,
    observe_sshd_config,
)
from linsba.policies import (
    DEFAULT_PROHIBITED_SERVICES,
    evaluate_audit_daemon_policy,
    evaluate_prohibited_services_policy,
    evaluate_inactive_account_policy,
    evaluate_password_age_policy,
    evaluate_required_services_policy,
    evaluate_root_account_policy,
    evaluate_ssh_config_permissions_policy,
    evaluate_ssh_password_auth_policy,
    evaluate_ssh_root_login_policy,
    evaluate_ssh_service_state_policy,
    evaluate_uid_zero_policy,
)


def check_auth_uid_zero(
    passwd_content: Optional[str] = None,
    passwd_path: str = "/etc/passwd",
    observation: Optional[PasswdObservation] = None,
) -> List[Finding]:
    """
    AUTH-001: UID 0 accounts.
    
    Orchestrates:
      1. Observing passwd entries from /etc/passwd (or injected content/observation).
      2. Evaluating observations against the UID 0 policy.
    Returns:
      List[Finding]: List of findings (standardized control interface).
    """
    if observation is None:
        observation = observe_passwd(passwd_content=passwd_content, passwd_path=passwd_path)
    return [evaluate_uid_zero_policy(observation)]


def check_auth_password_age(
    passwd_content: Optional[str] = None,
    shadow_content: Optional[str] = None,
    passwd_path: str = "/etc/passwd",
    shadow_path: str = "/etc/shadow",
    uid_min: int = 1000,
    min_days_required: int = 1,
    max_days_required: int = 90,
    correlation: Optional[CorrelationResult] = None,
) -> List[Finding]:
    """
    AUTH-002: Password aging.
    
    Orchestrates:
      1. Observing account identity from /etc/passwd (or injected content).
      2. Observing aging metadata from /etc/shadow (or injected content).
      3. Correlating accounts matching UID scope (UID >= uid_min, excluding root).
      4. Evaluating password aging policy.
    Returns:
      List[Finding]: One finding per applicable account, or an UNKNOWN finding.
    """
    if correlation is None:
        passwd_obs = observe_passwd(passwd_content=passwd_content, passwd_path=passwd_path)
        shadow_obs = observe_shadow(shadow_content=shadow_content, shadow_path=shadow_path)
        correlation = correlate_accounts(passwd_obs=passwd_obs, shadow_obs=shadow_obs, uid_min=uid_min)
    return evaluate_password_age_policy(
        correlation=correlation,
        min_days_required=min_days_required,
        max_days_required=max_days_required,
    )


def check_auth_inactive_accounts(
    passwd_content: Optional[str] = None,
    shadow_content: Optional[str] = None,
    passwd_path: str = "/etc/passwd",
    shadow_path: str = "/etc/shadow",
    uid_min: int = 1000,
    max_inactive_days: int = 30,
    correlation: Optional[CorrelationResult] = None,
) -> List[Finding]:
    """
    AUTH-003: Inactive accounts.
    
    Orchestrates:
      1. Observing account identity from /etc/passwd (or injected content).
      2. Observing aging metadata from /etc/shadow (or injected content).
      3. Correlating accounts matching UID scope (UID >= uid_min, excluding root).
      4. Evaluating account inactivity policy.
    Returns:
      List[Finding]: One finding per applicable account, or an UNKNOWN finding.
    """
    if correlation is None:
        passwd_obs = observe_passwd(passwd_content=passwd_content, passwd_path=passwd_path)
        shadow_obs = observe_shadow(shadow_content=shadow_content, shadow_path=shadow_path)
        correlation = correlate_accounts(passwd_obs=passwd_obs, shadow_obs=shadow_obs, uid_min=uid_min)
    return evaluate_inactive_account_policy(
        correlation=correlation,
        max_inactive_days=max_inactive_days,
    )


def check_auth_root_state(
    passwd_content: Optional[str] = None,
    shadow_content: Optional[str] = None,
    passwd_path: str = "/etc/passwd",
    shadow_path: str = "/etc/shadow",
    passwd_obs: Optional[PasswdObservation] = None,
    shadow_obs: Optional[ShadowObservation] = None,
) -> List[Finding]:
    """
    AUTH-004: Root account state and locked password.
    
    Orchestrates:
      1. Observing account identity from /etc/passwd (or injected content/observation).
      2. Observing password status from /etc/shadow (or injected content/observation).
      3. Evaluating whether root has UID 0 and password is locked or disabled.
    Returns:
      List[Finding]: List containing finding for AUTH-004.
    """
    if passwd_obs is None:
        passwd_obs = observe_passwd(passwd_content=passwd_content, passwd_path=passwd_path)
    if shadow_obs is None:
        shadow_obs = observe_shadow(shadow_content=shadow_content, shadow_path=shadow_path)
    return [evaluate_root_account_policy(passwd_obs=passwd_obs, shadow_obs=shadow_obs)]


def check_ssh_root_login(
    sshd_config_content: Optional[str] = None,
    sshd_config_path: str = "/etc/ssh/sshd_config",
    sshd_obs: Optional[SshdConfigObservation] = None,
) -> List[Finding]:
    """
    SSH-001: Root SSH Login.

    Orchestrates:
      1. Observing sshd configuration from /etc/ssh/sshd_config (or injected content/observation).
      2. Evaluating whether PermitRootLogin is explicitly set to 'no'.
    Returns:
      List[Finding]: List containing finding for SSH-001.
    """
    if sshd_obs is None:
        sshd_obs = observe_sshd_config(
            sshd_config_content=sshd_config_content,
            sshd_config_path=sshd_config_path,
        )
    return [evaluate_ssh_root_login_policy(sshd_obs)]


def check_ssh_password_auth(
    sshd_config_content: Optional[str] = None,
    sshd_config_path: str = "/etc/ssh/sshd_config",
    sshd_obs: Optional[SshdConfigObservation] = None,
) -> List[Finding]:
    """
    SSH-002: SSH Password Authentication.

    Orchestrates:
      1. Observing sshd configuration from /etc/ssh/sshd_config (or injected content/observation).
      2. Evaluating whether PasswordAuthentication is explicitly set to 'no'.
    Returns:
      List[Finding]: List containing finding for SSH-002.
    """
    if sshd_obs is None:
        sshd_obs = observe_sshd_config(
            sshd_config_content=sshd_config_content,
            sshd_config_path=sshd_config_path,
        )
    return [evaluate_ssh_password_auth_policy(sshd_obs)]


def check_ssh_config_permissions(
    sshd_config_path: str = "/etc/ssh/sshd_config",
    observation: Optional[FileMetadataObservation] = None,
) -> List[Finding]:
    """
    SSH-003: SSH Configuration Permissions.

    Orchestrates:
      1. Observing filesystem metadata (UID, GID, mode permissions) of sshd_config.
      2. Evaluating whether owner is root (UID 0), group is root (GID 0),
         and permissions do not permit group or other write access (max mode 0644).
    Returns:
      List[Finding]: List containing finding for SSH-003.
    """
    if observation is None:
        observation = observe_file_metadata(sshd_config_path)
    return [evaluate_ssh_config_permissions_policy(observation)]


def check_ssh_service(
    service: str = "sshd",
    observation: Optional[ServiceStateObservation] = None,
) -> List[Finding]:
    """
    SSH-004: SSH Service State.

    Orchestrates:
      1. Observing service runtime state (ActiveState, SubState) of sshd.
      2. Evaluating whether the service is active and running.
    Returns:
      List[Finding]: List containing finding for SSH-004.
    """
    if observation is None:
        observation = observe_service_state(service=service)
    return [evaluate_ssh_service_state_policy(observation)]


def check_required_services(
    required_services: Optional[Sequence[str]] = None,
    observations: Optional[Sequence[ServiceStateObservation]] = None,
) -> List[Finding]:
    """
    SERVICE-001: Required Services.

    Orchestrates:
      1. Normalizing the required services configuration (preserving order, removing duplicates).
      2. Collecting ServiceStateObservation for each required service via observe_service_state
         (or using provided injected observations for deterministic auditing/testing).
      3. Guaranteeing one authoritative observation per service to the policy.
      4. Evaluating each required service against the SERVICE-001 policy.

    Args:
      required_services: Sequence of service names required by the baseline (default: ["sshd"]).
      observations: Optional injected sequence of ServiceStateObservation objects for testing.

    Returns:
      List[Finding]: List of findings, one per normalized required service.
    """
    if required_services is None:
        required_services = ["sshd"]

    # 1. Normalize/deduplicate configuration in order
    seen = set()
    normalized_services: List[str] = []
    for s in required_services:
        if s not in seen:
            seen.add(s)
            normalized_services.append(s)

    if not normalized_services:
        return []

    # 2. Collect or resolve authoritative observations
    if observations is None:
        # Live execution: collect observation for each required service
        resolved_obs = [observe_service_state(service=s) for s in normalized_services]
    else:
        # Injected observations: normalize so first authoritative observation per service is retained
        obs_map = {}
        for obs in observations:
            if obs.service not in obs_map:
                obs_map[obs.service] = obs
        resolved_obs = list(obs_map.values())

    # 3. Evaluate policy
    return evaluate_required_services_policy(
        observations=resolved_obs,
        required_services=normalized_services,
    )


def check_prohibited_services(
    prohibited_services: Optional[Sequence[str]] = None,
    observations: Optional[Sequence[ServiceStateObservation]] = None,
) -> List[Finding]:
    """SERVICE-002: Collect or inject one observation per configured prohibited service."""
    services = DEFAULT_PROHIBITED_SERVICES if prohibited_services is None else prohibited_services
    normalized_services = list(dict.fromkeys(services))
    if not normalized_services:
        return []
    if observations is None:
        resolved_obs = [observe_service_state(service=s) for s in normalized_services]
    else:
        obs_map = {}
        for obs in observations:
            obs_map.setdefault(obs.service, obs)
        resolved_obs = list(obs_map.values())
    return evaluate_prohibited_services_policy(resolved_obs, normalized_services)



def check_audit_daemon(
    runtime: Optional[ServiceStateObservation] = None,
    boot: Optional[ServiceBootObservation] = None,
) -> List[Finding]:
    """Collect auditd runtime/boot facts unless explicitly injected."""
    if runtime is None:
        runtime = observe_service_state(service="auditd")
    if boot is None:
        boot = observe_service_boot(service="auditd")
    return [evaluate_audit_daemon_policy(runtime, boot)]
