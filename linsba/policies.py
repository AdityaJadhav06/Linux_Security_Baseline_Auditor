import stat
from typing import List, Optional, Sequence

from linsba.models import Finding, FindingStatus, PasswordStatus
from linsba.observations import (
    UNLIMITED,
    CorrelatedAccount,
    CorrelationResult,
    FileMetadataObservation,
    PasswdObservation,
    ServiceStateObservation,
    ServiceBootObservation,
    ShadowObservation,
    SshdConfigObservation,
)


def evaluate_uid_zero_policy(obs: PasswdObservation) -> Finding:
    """
    Evaluates whether only the root account has UID 0 based on PasswdObservation.
    
    Adheres to the core rule: Unable to verify != secure.
    Malformed or unreadable sources yield UNKNOWN, never a false PASS.
    """
    control_id = "AUTH-001"
    title = "UID 0 accounts"
    expected = "Only the root account has UID 0."

    # If an error occurred reading the source or parsing any entry, report UNKNOWN
    if obs.error or obs.is_malformed:
        reason = obs.error or "Malformed entries detected in passwd source."
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed="Passwd database could not be reliably verified.",
            evidence=f"{obs.source}: {reason}",
            details={"error": reason, "source": obs.source},
        )

    if obs.raw_entry_count == 0:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed="Passwd database is empty.",
            evidence=f"{obs.source}: contains zero account records.",
            details={"source": obs.source},
        )

    # Missing root account entirely
    if "root" not in obs.all_users:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.FAIL,
            expected=expected,
            observed="The root account is missing from the system.",
            evidence=f"{obs.source}: root account not found in passwd database.",
            details={"source": obs.source, "uid_zero_users": obs.uid_zero_users},
        )

    # Root exists but UID is not 0
    root_uid = obs.user_uids.get("root")
    if root_uid != 0:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.FAIL,
            expected=expected,
            observed=f"The root account does not have UID 0 (observed UID {root_uid}).",
            evidence=f"{obs.source}: root account has UID {root_uid}.",
            details={"source": obs.source, "root_uid": root_uid, "uid_zero_users": obs.uid_zero_users},
        )

    # Accounts other than root have UID 0
    non_root_uid_zero = [u for u in obs.uid_zero_users if u != "root"]
    if non_root_uid_zero:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.FAIL,
            expected=expected,
            observed=f"Accounts other than root have UID 0: {non_root_uid_zero}",
            evidence=f"{obs.source}: usernames with UID 0 = {obs.uid_zero_users}",
            details={
                "source": obs.source,
                "uid_zero_users": obs.uid_zero_users,
                "non_root_uid_zero": non_root_uid_zero,
            },
        )

    # Compliant: exactly root has UID 0
    return Finding(
        control_id=control_id,
        title=title,
        status=FindingStatus.PASS,
        expected=expected,
        observed="Only root has UID 0.",
        evidence=f"{obs.source}: usernames with UID 0 = {obs.uid_zero_users}",
        details={"source": obs.source, "uid_zero_users": obs.uid_zero_users},
    )


def evaluate_account_password_age_policy(
    account: CorrelatedAccount,
    min_days_required: int = 1,
    max_days_required: int = 90,
) -> Finding:
    """
    Evaluates password aging policy for a single applicable local account.
    """
    control_id = "AUTH-002"
    title = "Password aging"
    expected = (
        f"Minimum password age >= {min_days_required} day(s), "
        f"maximum password age <= {max_days_required} day(s)."
    )

    if account.aging is None:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed=f"Account '{account.username}': aging information unavailable in /etc/shadow.",
            evidence=f"Account: {account.username}, Shadow entry not found.",
            details={"username": account.username, "uid": account.uid},
        )

    aging = account.aging
    min_age = aging.minimum_age_days
    max_age = aging.maximum_age

    min_ok = min_age >= min_days_required

    if max_age == UNLIMITED:
        max_ok = False
        max_age_display = "UNLIMITED"
    else:
        max_ok = isinstance(max_age, int) and max_age <= max_days_required
        max_age_display = f"{max_age} day(s)"

    evidence = (
        f"Account: {account.username}, "
        f"Minimum password age: {min_age} day(s), "
        f"Maximum password age: {max_age_display}, "
        f"Policy minimum: {min_days_required} day(s), "
        f"Policy maximum: {max_days_required} day(s)"
    )
    details = {
        "username": account.username,
        "uid": account.uid,
        "minimum_age_days": min_age,
        "maximum_age": max_age,
        "policy_min_days": min_days_required,
        "policy_max_days": max_days_required,
    }

    if min_ok and max_ok:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.PASS,
            expected=expected,
            observed=f"Account '{account.username}': minimum age {min_age} day(s), maximum age {max_age_display}.",
            evidence=evidence,
            details=details,
        )

    reasons = []
    if not min_ok:
        reasons.append(f"minimum age {min_age} day(s) is below required {min_days_required} day(s)")
    if not max_ok:
        reasons.append(f"maximum age {max_age_display} exceeds required {max_days_required} day(s)")

    return Finding(
        control_id=control_id,
        title=title,
        status=FindingStatus.FAIL,
        expected=expected,
        observed=f"Account '{account.username}': {'; '.join(reasons)}.",
        evidence=evidence,
        details=details,
    )


def evaluate_password_age_policy(
    correlation: CorrelationResult,
    min_days_required: int = 1,
    max_days_required: int = 90,
) -> List[Finding]:
    """
    Evaluates password aging policy across correlated accounts.
    Returns a list of findings (one per applicable account),
    or a single UNKNOWN finding if correlation failed or no accounts exist.
    """
    control_id = "AUTH-002"
    title = "Password aging"
    expected = (
        f"Minimum password age >= {min_days_required} day(s), "
        f"maximum password age <= {max_days_required} day(s)."
    )

    if correlation.error:
        return [
            Finding(
                control_id=control_id,
                title=title,
                status=FindingStatus.UNKNOWN,
                expected=expected,
                observed="Password aging could not be evaluated due to source errors.",
                evidence=correlation.error,
                details={"error": correlation.error},
            )
        ]

    if correlation.empty_source_message:
        return [
            Finding(
                control_id=control_id,
                title=title,
                status=FindingStatus.UNKNOWN,
                expected=expected,
                observed=correlation.empty_source_message,
                evidence=f"Inconclusive evidence: {correlation.empty_source_message}",
                details={"empty_source": correlation.empty_source_message},
            )
        ]

    if not correlation.applicable_accounts:
        return [
            Finding(
                control_id=control_id,
                title=title,
                status=FindingStatus.UNKNOWN,
                expected=expected,
                observed="No applicable accounts were available for evaluation.",
                evidence="System contains zero local accounts matching applicable UID criteria.",
                details={"applicable_count": 0},
            )
        ]

    findings = []
    for account in correlation.applicable_accounts:
        findings.append(
            evaluate_account_password_age_policy(
                account,
                min_days_required=min_days_required,
                max_days_required=max_days_required,
            )
        )
    return findings


def evaluate_account_inactive_policy(
    account: CorrelatedAccount,
    max_inactive_days: int = 30,
) -> Finding:
    """
    Evaluates account inactivity policy for a single applicable local account.

    Status mapping:
      - 0 to max_inactive_days: PASS
      - > max_inactive_days: FAIL
      - None (unconfigured / disabled): FAIL
      - Missing shadow aging data: UNKNOWN
    """
    control_id = "AUTH-003"
    title = "Account inactivity period"
    expected = f"Inactive period <= {max_inactive_days} days"

    if account.aging is None:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed=f"Account '{account.username}': Unable to determine inactivity period (missing shadow record).",
            evidence=f"Account: {account.username}, Shadow entry not found.",
            remediation="Verify account presence and consistency between /etc/passwd and /etc/shadow.",
            details={"username": account.username, "uid": account.uid},
        )

    inactive_days = account.aging.inactive_days

    if inactive_days is None:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.FAIL,
            expected=expected,
            observed=f"Account '{account.username}': No inactivity period configured (disabled/unset).",
            evidence=f"Account: {account.username}, Inactive period: Not configured, Policy maximum: {max_inactive_days} days",
            remediation=f"Configure the account inactivity period to {max_inactive_days} days or less (e.g., 'chage --inactive {max_inactive_days} {account.username}').",
            details={
                "username": account.username,
                "uid": account.uid,
                "inactive_days": None,
                "policy_max_inactive_days": max_inactive_days,
            },
        )

    if inactive_days <= max_inactive_days:
        day_str = f"{inactive_days} day" if inactive_days == 1 else f"{inactive_days} days"
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.PASS,
            expected=expected,
            observed=f"Account '{account.username}': Inactive period = {day_str}.",
            evidence=f"Account: {account.username}, Inactive period: {day_str}, Policy maximum: {max_inactive_days} days",
            details={
                "username": account.username,
                "uid": account.uid,
                "inactive_days": inactive_days,
                "policy_max_inactive_days": max_inactive_days,
            },
        )

    # Exceeds max_inactive_days
    return Finding(
        control_id=control_id,
        title=title,
        status=FindingStatus.FAIL,
        expected=expected,
        observed=f"Account '{account.username}': Inactive period is {inactive_days} days, exceeding maximum limit of {max_inactive_days} days.",
        evidence=f"Account: {account.username}, Inactive period: {inactive_days} days, Policy maximum: {max_inactive_days} days",
        remediation=f"Configure the account inactivity period to {max_inactive_days} days or less (e.g., 'chage --inactive {max_inactive_days} {account.username}').",
        details={
            "username": account.username,
            "uid": account.uid,
            "inactive_days": inactive_days,
            "policy_max_inactive_days": max_inactive_days,
        },
    )


def evaluate_inactive_account_policy(
    correlation: CorrelationResult,
    max_inactive_days: int = 30,
) -> List[Finding]:
    """
    Evaluates account inactivity policy across correlated accounts.
    Returns a list of findings (one per applicable account),
    or a single UNKNOWN finding if correlation failed or no accounts exist.
    """
    control_id = "AUTH-003"
    title = "Account inactivity period"
    expected = f"Inactive period <= {max_inactive_days} days"

    if correlation.error:
        return [
            Finding(
                control_id=control_id,
                title=title,
                status=FindingStatus.UNKNOWN,
                expected=expected,
                observed="Account inactivity could not be evaluated due to source errors.",
                evidence=correlation.error,
                remediation="Resolve underlying passwd or shadow file access/syntax errors.",
                details={"error": correlation.error},
            )
        ]

    if correlation.empty_source_message:
        return [
            Finding(
                control_id=control_id,
                title=title,
                status=FindingStatus.UNKNOWN,
                expected=expected,
                observed=correlation.empty_source_message,
                evidence=f"Inconclusive evidence: {correlation.empty_source_message}",
                remediation="Verify the source file, its syntax and explicit policy settings before considering changes.",
                details={"empty_source": correlation.empty_source_message},
            )
        ]

    if not correlation.applicable_accounts:
        return [
            Finding(
                control_id=control_id,
                title=title,
                status=FindingStatus.UNKNOWN,
                expected=expected,
                observed="No applicable accounts were available for evaluation.",
                evidence="System contains zero local accounts matching applicable UID criteria.",
                remediation="Verify whether user accounts exist or adjust auditor UID scope boundary.",
                details={"applicable_count": 0},
            )
        ]

    findings = []
    for account in correlation.applicable_accounts:
        findings.append(
            evaluate_account_inactive_policy(
                account,
                max_inactive_days=max_inactive_days,
            )
        )
    return findings


def evaluate_root_account_policy(
    passwd_obs: PasswdObservation,
    shadow_obs: ShadowObservation,
) -> Finding:
    """
    Evaluates AUTH-004: Root account state and locked password.

    Baseline rule:
      Root account must exist, must have UID 0, and its password must be
      locked or disabled in /etc/shadow.

    Decision tree:
      1. Passwd source unreadable or malformed -> UNKNOWN.
      2. Passwd source empty -> UNKNOWN.
      3. Shadow source unreadable or malformed -> UNKNOWN.
      4. Shadow source empty -> UNKNOWN.
      5. Root missing from passwd -> FAIL.
      6. Root UID != 0 -> FAIL.
      7. Root missing from shadow -> UNKNOWN.
      8. Root password state:
         - LOCKED -> PASS.
         - DISABLED -> PASS.
         - UNLOCKED -> FAIL (with remediation: 'passwd -l root').
         - EMPTY -> FAIL (with remediation: 'passwd -l root').
    """
    control_id = "AUTH-004"
    title = "Root account state and locked password"
    expected = "Root account must exist with UID 0 and have its password locked or disabled."

    # 1 & 2: Check passwd observation validity
    if passwd_obs.error or passwd_obs.is_malformed:
        err = passwd_obs.error or "Passwd source malformed."
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed="Passwd database could not be reliably verified.",
            evidence=f"{passwd_obs.source}: {err}",
            remediation="Resolve underlying passwd file access or syntax errors.",
            details={"error": err, "source": passwd_obs.source},
        )

    if passwd_obs.raw_entry_count == 0:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed="Passwd database is empty.",
            evidence=f"{passwd_obs.source}: contains zero account records.",
            remediation="Verify the source file, its syntax and explicit policy settings before considering changes.",
            details={"source": passwd_obs.source},
        )

    # 3 & 4: Check shadow observation validity
    if shadow_obs.error or shadow_obs.is_malformed:
        err = shadow_obs.error or "Shadow source malformed."
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed="Shadow database could not be reliably verified.",
            evidence=f"{shadow_obs.source}: {err}",
            remediation="Resolve underlying shadow file access or syntax errors.",
            details={"error": err, "source": shadow_obs.source},
        )

    if shadow_obs.raw_entry_count == 0:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed="Shadow source contains zero account records.",
            evidence=f"{shadow_obs.source}: contains zero account records.",
            remediation="Verify the source file, its syntax and explicit policy settings before considering changes.",
            details={"source": shadow_obs.source},
        )

    # 5: Root presence in /etc/passwd
    if "root" not in passwd_obs.all_users:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.FAIL,
            expected=expected,
            observed="The root account is missing from the passwd database.",
            evidence=f"{passwd_obs.source}: root account not found in user database.",
            remediation="Restore the root administrative account in /etc/passwd.",
            details={"source": passwd_obs.source},
        )

    # 6: Root UID check
    root_uid = passwd_obs.user_uids.get("root")
    if root_uid != 0:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.FAIL,
            expected=expected,
            observed=f"The root account does not have UID 0 (observed UID {root_uid}).",
            evidence=f"{passwd_obs.source}: root account configured with UID {root_uid}.",
            remediation="Assign UID 0 to the root administrative account in /etc/passwd.",
            details={"source": passwd_obs.source, "root_uid": root_uid},
        )

    # 7: Root presence in /etc/shadow
    if "root" not in shadow_obs.password_statuses:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed="Root account is missing from the shadow database.",
            evidence=f"{shadow_obs.source}: root entry not found in shadow database.",
            remediation="Verify account consistency between /etc/passwd and /etc/shadow.",
            details={"source": shadow_obs.source},
        )

    # 8: Root password state
    pwd_status = shadow_obs.password_statuses["root"]

    if pwd_status == PasswordStatus.LOCKED:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.PASS,
            expected=expected,
            observed="Root account has UID 0 and its password is locked.",
            evidence=f"{shadow_obs.source}: root password status is LOCKED.",
            details={"root_uid": 0, "password_status": pwd_status.value},
        )

    if pwd_status == PasswordStatus.DISABLED:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.PASS,
            expected=expected,
            observed="Root account has UID 0 and password authentication is disabled.",
            evidence=f"{shadow_obs.source}: root password status is DISABLED (*).",
            details={"root_uid": 0, "password_status": pwd_status.value},
        )

    if pwd_status == PasswordStatus.EMPTY:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.FAIL,
            expected=expected,
            observed="Root account password field is empty (passwordless root login allowed).",
            evidence=f"{shadow_obs.source}: root password status is EMPTY.",
            remediation="Lock the root account password immediately using 'passwd -l root'.",
            details={"root_uid": 0, "password_status": pwd_status.value},
        )

    # UNLOCKED
    return Finding(
        control_id=control_id,
        title=title,
        status=FindingStatus.FAIL,
        expected=expected,
        observed="Root account has an active, unlocked password configured.",
        evidence=f"{shadow_obs.source}: root password status is UNLOCKED.",
        remediation="Lock the root account password using 'passwd -l root' or 'usermod -L root'.",
        details={"root_uid": 0, "password_status": pwd_status.value},
    )


def evaluate_ssh_root_login_policy(obs: SshdConfigObservation) -> Finding:
    """
    Evaluates SSH-001: Root SSH Login.

    Baseline rule:
      PermitRootLogin must be explicitly configured to 'no'.

    Status mapping:
      - 'no' -> PASS
      - 'yes' -> FAIL
      - 'prohibit-password' -> FAIL
      - 'forced-commands-only' -> FAIL
      - Directive absent -> UNKNOWN (audits explicit configuration in source)
      - Empty source -> UNKNOWN
      - Source unreadable or malformed -> UNKNOWN
    """
    control_id = "SSH-001"
    title = "Root SSH login"
    expected = "PermitRootLogin must be explicitly configured to 'no'."

    if obs.root_scope_unresolved:
        return Finding(control_id, title, FindingStatus.UNKNOWN, expected,
                       "Effective SSH setting cannot be established from unresolved Include or Match scope.",
                       f"{obs.source}: conditional or included settings require verification.",
                       "Verify effective SSH configuration and all applicable connection contexts.",
                       {"source": obs.source, "scope_unresolved": True})

    if obs.error and not obs.is_malformed:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed="SSH daemon configuration could not be read or accessed.",
            evidence=f"{obs.source}: {obs.error}",
            remediation="Ensure /etc/ssh/sshd_config exists and is readable by the auditor.",
            details={"error": obs.error, "source": obs.source},
        )

    if obs.is_malformed:
        reason = obs.error or "Malformed directive syntax detected in sshd_config."
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed=f"SSH daemon configuration contains malformed or invalid directives ({reason}).",
            evidence=f"{obs.source}: {reason}",
            remediation="Ensure /etc/ssh/sshd_config contains valid syntax and directives.",
            details={"error": reason, "source": obs.source},
        )

    if obs.raw_line_count == 0:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed="SSH daemon configuration file is empty.",
            evidence=f"{obs.source}: contains zero configuration lines.",
            remediation="Verify the source file, its syntax and explicit policy settings before considering changes.",
            details={"source": obs.source},
        )

    if obs.permit_root_login is None:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed="PermitRootLogin directive is absent from configuration.",
            evidence=f"{obs.source}: PermitRootLogin directive not explicitly configured.",
            remediation="Verify the source file, its syntax and explicit policy settings before considering changes.",
            details={"source": obs.source, "permit_root_login": None},
        )

    val = obs.permit_root_login

    if val == "no":
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.PASS,
            expected=expected,
            observed="PermitRootLogin is explicitly set to 'no'.",
            evidence=f"{obs.source}: PermitRootLogin = no",
            details={"source": obs.source, "permit_root_login": "no"},
        )

    if val == "yes":
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.FAIL,
            expected=expected,
            observed="PermitRootLogin is set to 'yes' (direct root login permitted).",
            evidence=f"{obs.source}: PermitRootLogin = yes",
            remediation="Set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload the SSH service.",
            details={"source": obs.source, "permit_root_login": "yes"},
        )

    if val == "prohibit-password":
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.FAIL,
            expected=expected,
            observed="PermitRootLogin is set to 'prohibit-password' (key/non-password root login permitted).",
            evidence=f"{obs.source}: PermitRootLogin = prohibit-password",
            remediation="Set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload the SSH service.",
            details={"source": obs.source, "permit_root_login": "prohibit-password"},
        )

    if val == "forced-commands-only":
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.FAIL,
            expected=expected,
            observed="PermitRootLogin is set to 'forced-commands-only' (root login permitted for forced commands).",
            evidence=f"{obs.source}: PermitRootLogin = forced-commands-only",
            remediation="Set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload the SSH service.",
            details={"source": obs.source, "permit_root_login": "forced-commands-only"},
        )

    # Any other unrecognized state -> UNKNOWN
    return Finding(
        control_id=control_id,
        title=title,
        status=FindingStatus.UNKNOWN,
        expected=expected,
        observed=f"PermitRootLogin has an unexpected state '{val}'.",
        evidence=f"{obs.source}: PermitRootLogin = {val}",
        remediation="Verify the source file, its syntax and explicit policy settings before considering changes.",
        details={"source": obs.source, "permit_root_login": val},
    )


def evaluate_ssh_password_auth_policy(obs: SshdConfigObservation) -> Finding:
    """
    Evaluates SSH-002: SSH Password Authentication policy against an SshdConfigObservation.

    Baseline rule:
      PasswordAuthentication must be explicitly configured to 'no'.

    Status mapping:
      - 'no' -> PASS
      - 'yes' -> FAIL
      - Directive absent -> UNKNOWN (audits explicit configuration in source)
      - Empty source -> UNKNOWN
      - Source unreadable or malformed -> UNKNOWN
    """
    control_id = "SSH-002"
    title = "SSH password authentication"
    expected = "PasswordAuthentication must be explicitly configured to 'no'."

    if obs.password_scope_unresolved:
        return Finding(control_id, title, FindingStatus.UNKNOWN, expected,
                       "Effective SSH setting cannot be established from unresolved Include or Match scope.",
                       f"{obs.source}: conditional or included settings require verification.",
                       "Verify effective SSH configuration and all applicable connection contexts.",
                       {"source": obs.source, "scope_unresolved": True})

    if obs.error and not obs.is_malformed:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed="SSH daemon configuration could not be read or accessed.",
            evidence=f"{obs.source}: {obs.error}",
            remediation="Ensure /etc/ssh/sshd_config exists and is readable by the auditor.",
            details={"error": obs.error, "source": obs.source},
        )

    if obs.is_malformed:
        reason = obs.error or "Malformed directive syntax detected in sshd_config."
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed=f"SSH daemon configuration contains malformed or invalid directives ({reason}).",
            evidence=f"{obs.source}: {reason}",
            remediation="Ensure /etc/ssh/sshd_config contains valid syntax and directives.",
            details={"error": reason, "source": obs.source},
        )

    if obs.raw_line_count == 0:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed="SSH daemon configuration file is empty.",
            evidence=f"{obs.source}: contains zero configuration lines.",
            remediation="Verify the source file, its syntax and explicit policy settings before considering changes.",
            details={"source": obs.source},
        )

    if obs.password_authentication is None:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed="PasswordAuthentication directive is absent from configuration.",
            evidence=f"{obs.source}: PasswordAuthentication directive not explicitly configured.",
            remediation="Verify the source file, its syntax and explicit policy settings before considering changes.",
            details={"source": obs.source, "password_authentication": None},
        )

    val = obs.password_authentication

    if val == "no":
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.PASS,
            expected=expected,
            observed="PasswordAuthentication is explicitly set to 'no'.",
            evidence=f"{obs.source}: PasswordAuthentication = no",
            details={"source": obs.source, "password_authentication": "no"},
        )

    if val == "yes":
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.FAIL,
            expected=expected,
            observed="PasswordAuthentication is set to 'yes' (password authentication permitted).",
            evidence=f"{obs.source}: PasswordAuthentication = yes",
            remediation="Set 'PasswordAuthentication no' in /etc/ssh/sshd_config and reload the SSH service.",
            details={"source": obs.source, "password_authentication": "yes"},
        )

    # Any other unrecognized state -> UNKNOWN
    return Finding(
        control_id=control_id,
        title=title,
        status=FindingStatus.UNKNOWN,
        expected=expected,
        observed=f"PasswordAuthentication has an unexpected state '{val}'.",
        evidence=f"{obs.source}: PasswordAuthentication = {val}",
        remediation="Verify the source file, its syntax and explicit policy settings before considering changes.",
        details={"source": obs.source, "password_authentication": val},
    )


def evaluate_ssh_config_permissions_policy(obs: FileMetadataObservation) -> Finding:
    """
    Evaluates SSH-003: SSH Configuration Permissions policy against a FileMetadataObservation.

    Baseline rule:
      Target file must exist, be owned by root (UID 0) and group root (GID 0),
      and not be writable by group or other (stat.S_IWGRP == 0 and stat.S_IWOTH == 0).
      Maximum permitted mode is 0644 (or more restrictive: 0640, 0600, 0444).
      Symlinks are treated as UNKNOWN (symlinks are not audited in MVP).
    """
    control_id = "SSH-003"
    title = "SSH configuration file permissions and ownership"
    expected = (
        "File must be owned by root:root (UID 0, GID 0) and not writable by group or other "
        "(max mode 0644, e.g. 0644, 0640, 0600)."
    )

    if obs.error:
        err_lower = obs.error.lower()
        if "no such file" in err_lower or "not found" in err_lower:
            observed_msg = f"SSH configuration file '{obs.source}' does not exist or cannot be found."
        else:
            observed_msg = f"Filesystem metadata could not be verified due to access or I/O error ({obs.error})."
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed=observed_msg,
            evidence=f"{obs.source}: {obs.error}",
            remediation=f"Ensure '{obs.source}' exists and is accessible by the auditor.",
            details={"source": obs.source, "error": obs.error},
        )

    if obs.is_symlink:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed=f"SSH configuration file '{obs.source}' is a symbolic link (symlinks are not evaluated in MVP baseline).",
            evidence=f"{obs.source}: target is a symbolic link.",
            remediation="Verify the source file, its syntax and explicit policy settings before considering changes.",
            details={"source": obs.source, "is_symlink": True},
        )

    if obs.is_regular is not True:
        status = FindingStatus.FAIL if obs.is_regular is False else FindingStatus.UNKNOWN
        return Finding(control_id, title, status, expected,
                       "Target is not a regular file." if obs.is_regular is False else "Target file type is unverified.",
                       f"{obs.source}: is_regular={obs.is_regular}",
                       "Review and restore the expected regular SSH configuration file." if status == FindingStatus.FAIL else
                       "Verify the target is a regular file without following symlinks.",
                       {"source": obs.source, "is_regular": obs.is_regular})

    if obs.uid is None or obs.gid is None or obs.mode is None:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed=f"Incomplete filesystem metadata observed for '{obs.source}'.",
            evidence=f"{obs.source}: uid={obs.uid}, gid={obs.gid}, mode={obs.mode}",
            remediation=f"Ensure complete filesystem attributes can be read for '{obs.source}'.",
            details={"source": obs.source, "uid": obs.uid, "gid": obs.gid, "mode": obs.mode},
        )

    violations = []
    remediations = []

    if obs.uid != 0:
        violations.append(f"owner UID is {obs.uid} (expected 0/root)")
        remediations.append(f"chown root {obs.source}")

    if obs.gid != 0:
        violations.append(f"group GID is {obs.gid} (expected 0/root)")
        remediations.append(f"chown :root {obs.source}")

    octal_mode_str = f"{obs.mode:04o}"
    group_writable = bool(obs.mode & stat.S_IWGRP)
    other_writable = bool(obs.mode & stat.S_IWOTH)
    insecure_mode = bool(obs.mode & ~0o644)

    if group_writable or other_writable:
        perm_reasons = []
        if group_writable:
            perm_reasons.append("group-writable")
        if other_writable:
            perm_reasons.append("other-writable (world-writable)")
        violations.append(
            f"permissions {octal_mode_str} permit unauthorized modification ({', '.join(perm_reasons)})"
        )
        remediations.append(f"chmod 0600 {obs.source}")

    elif insecure_mode:
        violations.append(f"permissions {octal_mode_str} exceed the maximum permission mask 0644")
        remediations.append(f"chmod 0600 {obs.source}")

    if violations:
        if (obs.uid != 0 or obs.gid != 0) and insecure_mode:
            remedy_text = f"chown root:root {obs.source} && chmod 0600 {obs.source}"
        else:
            remedy_text = " && ".join(remediations)

        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.FAIL,
            expected=expected,
            observed=f"'{obs.source}': {'; '.join(violations)}.",
            evidence=f"Source: {obs.source}, UID: {obs.uid}, GID: {obs.gid}, Mode: {octal_mode_str}",
            remediation=f"Run '{remedy_text}' to secure the configuration file.",
            details={
                "source": obs.source,
                "uid": obs.uid,
                "gid": obs.gid,
                "mode": octal_mode_str,
                "violations": violations,
            },
        )

    return Finding(
        control_id=control_id,
        title=title,
        status=FindingStatus.PASS,
        expected=expected,
        observed=f"'{obs.source}' is owned by root:root (0:0) with secure permissions {octal_mode_str}.",
        evidence=f"Source: {obs.source}, UID: {obs.uid}, GID: {obs.gid}, Mode: {octal_mode_str}",
        remediation=None,
        details={
            "source": obs.source,
            "uid": obs.uid,
            "gid": obs.gid,
            "mode": octal_mode_str,
        },
    )


def evaluate_ssh_service_state_policy(obs: ServiceStateObservation) -> Finding:
    """
    Evaluates SSH-004: SSH Service State policy against a ServiceStateObservation.

    Baseline rule:
      The SSH service (default: sshd) must be active and running:
        active_state == "active" AND sub_state == "running" -> PASS
      Any other state (inactive/dead, failed/failed, active/failed, activating, etc.) -> FAIL
      Missing properties, collection errors, or unavailable systemd -> UNKNOWN
      ("Unable to verify != secure")
    """
    control_id = "SSH-004"
    title = "SSH service state"
    expected = f"Service '{obs.service}' must be active and running (ActiveState=active, SubState=running)."

    if obs.error:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed=f"Unable to verify '{obs.service}' service state ({obs.error}).",
            evidence=f"Service: {obs.service}, Error: {obs.error}",
            remediation=f"Ensure '{obs.service}' service is installed and accessible by the service manager.",
            details={"service": obs.service, "error": obs.error},
        )

    if obs.active_state is None or obs.sub_state is None:
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.UNKNOWN,
            expected=expected,
            observed=f"Unable to verify '{obs.service}' service state due to incomplete observation (ActiveState={obs.active_state}, SubState={obs.sub_state}).",
            evidence=f"Service: {obs.service}, ActiveState: {obs.active_state}, SubState: {obs.sub_state}",
            remediation=f"Ensure complete service properties can be queried for '{obs.service}'.",
            details={"service": obs.service, "active_state": obs.active_state, "sub_state": obs.sub_state},
        )

    if obs.active_state == "active" and obs.sub_state == "running":
        return Finding(
            control_id=control_id,
            title=title,
            status=FindingStatus.PASS,
            expected=expected,
            observed=f"Service '{obs.service}' is active and running (ActiveState={obs.active_state}, SubState={obs.sub_state}).",
            evidence=f"Service: {obs.service}, ActiveState: {obs.active_state}, SubState: {obs.sub_state}",
            remediation=None,
            details={"service": obs.service, "active_state": obs.active_state, "sub_state": obs.sub_state},
        )

    return Finding(
        control_id=control_id,
        title=title,
        status=FindingStatus.FAIL,
        expected=expected,
        observed=f"Service '{obs.service}' is not in running state (ActiveState={obs.active_state}, SubState={obs.sub_state}).",
        evidence=f"Service: {obs.service}, ActiveState: {obs.active_state}, SubState: {obs.sub_state}",
        remediation=f"Run 'systemctl enable --now {obs.service}' to start and enable the SSH service.",
        details={"service": obs.service, "active_state": obs.active_state, "sub_state": obs.sub_state},
    )


def evaluate_required_services_policy(
    observations: Sequence[ServiceStateObservation],
    required_services: Optional[Sequence[str]] = None,
) -> List[Finding]:
    """
    Evaluates SERVICE-001: Required Services policy against a sequence of ServiceStateObservation objects.

    Baseline rule:
      Each required service must be active and running:
        active_state == "active" AND sub_state == "running" -> PASS (remediation: None)
      Any other complete state (inactive/dead, failed/failed, transitional, etc.) -> FAIL
      Missing properties, collection errors, or unobserved required services -> UNKNOWN
      ("Unable to verify != secure")

    Args:
      observations: Sequence of ServiceStateObservation objects collected from system.
      required_services: Sequence of required service names (defaults to ["sshd"]).

    Returns:
      List[Finding]: List of structured findings, one per required service in supplied order.
    """
    if required_services is None:
        required_services = ["sshd"]

    if not required_services:
        return []

    # Map observations by service name for lookup
    obs_map = {obs.service: obs for obs in observations}

    findings: List[Finding] = []
    control_id = "SERVICE-001"

    for service in required_services:
        title = f"Required service: {service}"
        expected = f"Service '{service}' must be active and running (ActiveState=active, SubState=running)."

        obs = obs_map.get(service)
        if obs is None:
            findings.append(
                Finding(
                    control_id=control_id,
                    title=title,
                    status=FindingStatus.UNKNOWN,
                    expected=expected,
                    observed=f"Unable to verify '{service}' service state (No observation collected for service).",
                    evidence=f"Service: {service}, Error: Service state was not observed",
                    remediation=f"Ensure '{service}' service is installed and accessible by the service manager.",
                    details={"service": service, "active_state": None, "sub_state": None, "error": "Service state was not observed"},
                )
            )
            continue

        if obs.error:
            findings.append(
                Finding(
                    control_id=control_id,
                    title=title,
                    status=FindingStatus.UNKNOWN,
                    expected=expected,
                    observed=f"Unable to verify '{service}' service state ({obs.error}).",
                    evidence=f"Service: {service}, Error: {obs.error}",
                    remediation=f"Ensure '{service}' service is installed and accessible by the service manager.",
                    details={"service": service, "error": obs.error},
                )
            )
            continue

        if obs.active_state is None or obs.sub_state is None:
            findings.append(
                Finding(
                    control_id=control_id,
                    title=title,
                    status=FindingStatus.UNKNOWN,
                    expected=expected,
                    observed=f"Unable to verify '{service}' service state due to incomplete observation (ActiveState={obs.active_state}, SubState={obs.sub_state}).",
                    evidence=f"Service: {service}, ActiveState: {obs.active_state}, SubState: {obs.sub_state}",
                    remediation=f"Ensure complete service properties can be queried for '{service}'.",
                    details={"service": service, "active_state": obs.active_state, "sub_state": obs.sub_state},
                )
            )
            continue

        if obs.active_state == "active" and obs.sub_state == "running":
            findings.append(
                Finding(
                    control_id=control_id,
                    title=title,
                    status=FindingStatus.PASS,
                    expected=expected,
                    observed=f"Service '{service}' is active and running (ActiveState={obs.active_state}, SubState={obs.sub_state}).",
                    evidence=f"Service: {service}, ActiveState: {obs.active_state}, SubState: {obs.sub_state}",
                    remediation=None,
                    details={"service": service, "active_state": obs.active_state, "sub_state": obs.sub_state},
                )
            )
            continue

        findings.append(
            Finding(
                control_id=control_id,
                title=title,
                status=FindingStatus.FAIL,
                expected=expected,
                observed=f"Service '{service}' is not in running state (ActiveState={obs.active_state}, SubState={obs.sub_state}).",
                evidence=f"Service: {service}, ActiveState: {obs.active_state}, SubState: {obs.sub_state}",
                remediation=f"Run 'systemctl enable --now {service}' to start and enable the required service.",
                details={"service": service, "active_state": obs.active_state, "sub_state": obs.sub_state},
            )
        )

    return findings


DEFAULT_PROHIBITED_SERVICES = ("telnet", "rsh", "rlogin", "ypbind", "tftp")


def evaluate_prohibited_services_policy(
    observations: Sequence[ServiceStateObservation],
    prohibited_services: Optional[Sequence[str]] = None,
) -> List[Finding]:
    """SERVICE-002: Verify prohibited services are inactive using only supplied facts."""
    services = DEFAULT_PROHIBITED_SERVICES if prohibited_services is None else prohibited_services
    obs_map = {}
    for obs in observations:
        obs_map.setdefault(obs.service, obs)
    findings: List[Finding] = []
    for service in services:
        obs = obs_map.get(service)
        active = obs.active_state if obs else None
        sub = obs.sub_state if obs else None
        error = obs.error if obs else "Service state was not observed"
        details = {"service": service, "active_state": active, "sub_state": sub}
        evidence = f"Service: {service}, ActiveState: {active}, SubState: {sub}"
        status = FindingStatus.UNKNOWN
        remediation = f"Ensure complete service properties can be queried for '{service}'."
        if error:
            details["error"] = error
            evidence += f", Error: {error}"
            observed = f"Unable to verify '{service}' service state ({error})."
        elif not active or not sub:
            observed = f"Unable to verify '{service}' service state due to incomplete observation."
        elif active in ("inactive", "failed"):
            status = FindingStatus.PASS
            observed = f"Prohibited service '{service}' is not running (ActiveState={active}, SubState={sub})."
            remediation = None
        elif active in ("active", "activating", "reloading", "deactivating"):
            status = FindingStatus.FAIL
            observed = f"Prohibited service '{service}' is active or transitioning (ActiveState={active}, SubState={sub})."
            remediation = f"Run 'systemctl stop {service} && systemctl disable --now {service}' to disable and stop the prohibited service."
        else:
            observed = f"Unable to verify '{service}' service state due to unrecognized ActiveState={active}."
        findings.append(Finding(
            control_id="SERVICE-002",
            title=f"Prohibited service: {service}",
            status=status,
            expected=f"Service '{service}' must be inactive or failed (not running).",
            observed=observed,
            evidence=evidence,
            remediation=remediation,
            details=details,
        ))
    return findings



def evaluate_audit_daemon_policy(
    runtime: ServiceStateObservation,
    boot: ServiceBootObservation,
) -> Finding:
    """SERVICE-003: auditd must run now and be persistently enabled at boot."""
    details = {"service": "auditd", "active_state": runtime.active_state,
               "sub_state": runtime.sub_state, "unit_file_state": boot.unit_file_state}
    known_active = {"active", "inactive", "failed", "activating", "deactivating", "reloading", "maintenance", "refreshing"}
    nonpersistent = {"disabled", "enabled-runtime", "masked", "masked-runtime", "linked", "linked-runtime", "transient"}
    complete = (runtime.service == "auditd" and boot.service == "auditd"
                and not runtime.error and not boot.error
                and runtime.active_state in known_active and bool(runtime.sub_state)
                and boot.unit_file_state in nonpersistent | {"enabled", "static", "indirect", "alias", "generated", "bad", "not-found"})
    status = FindingStatus.UNKNOWN
    observed = "Unable to verify auditd runtime and persistent boot enablement."
    remediation = "Verify auditd installation, service properties, and persistent boot dependencies."
    if complete:
        if runtime.active_state != "active" or runtime.sub_state != "running" or boot.unit_file_state in nonpersistent:
            status = FindingStatus.FAIL
            observed = "auditd is not running or is not persistently enabled."
            remediation = "Configure auditd to run and start persistently at boot using your distribution's service-management procedure."
        elif boot.unit_file_state == "enabled":
            status = FindingStatus.PASS
            observed = "auditd is active/running and persistently enabled at boot."
            remediation = None
    return Finding(
        control_id="SERVICE-003", title="Audit daemon runtime and boot enablement",
        status=status, expected="auditd must be active/running and persistently enabled at boot.",
        observed=observed,
        evidence=f"Service: auditd, ActiveState: {runtime.active_state}, SubState: {runtime.sub_state}, UnitFileState: {boot.unit_file_state}",
        remediation=remediation, details=details,
    )
