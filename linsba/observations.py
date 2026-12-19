import os
import platform
import stat
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from linsba.commands import capture_command
from linsba.models import PasswordStatus


@dataclass
class PasswdEntry:
    """Represents a parsed account entry needed for UID auditing."""
    username: str
    uid: int


@dataclass
class PasswdObservation:
    """Observations gathered from the /etc/passwd file."""
    source: str
    entries: List[PasswdEntry] = field(default_factory=list)
    uid_zero_users: List[str] = field(default_factory=list)
    all_users: List[str] = field(default_factory=list)
    user_uids: Dict[str, int] = field(default_factory=dict)
    error: Optional[str] = None
    is_malformed: bool = False
    raw_entry_count: int = 0


def observe_passwd(
    passwd_content: Optional[str] = None,
    passwd_path: str = "/etc/passwd"
) -> PasswdObservation:
    """
    Collects facts from /etc/passwd or injected content without evaluating policy.
    
    Catches OSError (missing file, permission denied, etc.) safely.
    Rejects malformed lines and duplicate accounts to prevent incomplete evaluation.
    Never exposes raw line content or credential fields.
    """
    source = passwd_path

    if passwd_content is None:
        try:
            with open(passwd_path, "r", encoding="utf-8") as f:
                content = f.read()
        except (OSError, UnicodeError) as e:
            return PasswdObservation(
                source=source,
                error="Cannot read passwd source: unavailable or invalid encoding"
            )
    else:
        content = passwd_content

    lines = content.splitlines()
    entries: List[PasswdEntry] = []
    uid_zero_users: List[str] = []
    all_users: List[str] = []
    user_uids: Dict[str, int] = {}
    seen_usernames = set()
    valid_line_count = 0

    for line_number, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line:
            # Normalize whitespace/empty lines
            continue

        valid_line_count += 1
        fields = line.split(":")

        # Standard /etc/passwd entry has 7 colon-separated fields
        if len(fields) != 7:
            return PasswdObservation(
                source=source,
                is_malformed=True,
                error=f"Malformed entry at line {line_number}: expected 7 colon-separated fields, got {len(fields)}.",
                raw_entry_count=valid_line_count,
            )

        username = fields[0]
        if not username:
            return PasswdObservation(
                source=source,
                is_malformed=True,
                error=f"Malformed entry at line {line_number}: username field is empty.",
                raw_entry_count=valid_line_count,
            )

        if username in seen_usernames:
            return PasswdObservation(
                source=source,
                is_malformed=True,
                error=f"Duplicate username detected at line {line_number}.",
                raw_entry_count=valid_line_count,
            )
        seen_usernames.add(username)

        try:
            uid = int(fields[2])
        except ValueError:
            return PasswdObservation(
                source=source,
                is_malformed=True,
                error=f"Malformed entry at line {line_number}: non-integer UID.",
                raw_entry_count=valid_line_count,
            )

        entry = PasswdEntry(
            username=username,
            uid=uid,
        )
        entries.append(entry)
        all_users.append(username)
        user_uids[username] = uid
        if uid == 0:
            uid_zero_users.append(username)

    if valid_line_count == 0:
        return PasswdObservation(
            source=source,
            raw_entry_count=0,
        )

    return PasswdObservation(
        source=source,
        entries=entries,
        uid_zero_users=uid_zero_users,
        all_users=all_users,
        user_uids=user_uids,
        raw_entry_count=valid_line_count,
    )


UNLIMITED = "UNLIMITED"


@dataclass
class PasswordAgingEntry:
    """
    Aging metadata for an account in /etc/shadow.
    Password hashes and raw lines are strictly never retained.
    """
    username: str
    minimum_age_days: int
    maximum_age: object  # int or UNLIMITED constant
    inactive_days: Optional[int] = None


@dataclass
class ShadowObservation:
    """Observations gathered from /etc/shadow."""
    source: str
    entries: Dict[str, PasswordAgingEntry] = field(default_factory=dict)
    password_statuses: Dict[str, PasswordStatus] = field(default_factory=dict)
    error: Optional[str] = None
    is_malformed: bool = False
    raw_entry_count: int = 0


def observe_shadow(
    shadow_content: Optional[str] = None,
    shadow_path: str = "/etc/shadow"
) -> ShadowObservation:
    """
    Collects password aging facts from /etc/shadow or injected content.
    
    Catches OSError safely. Discards password hashes and raw lines immediately.
    Rejects malformed lines and duplicate accounts.
    Semantically maps unlimited password age (>=99999 or empty) to UNLIMITED.
    """
    source = shadow_path

    if shadow_content is None:
        try:
            with open(shadow_path, "r", encoding="utf-8") as f:
                content = f.read()
        except (OSError, UnicodeError) as e:
            return ShadowObservation(
                source=source,
                error="Cannot read shadow source: unavailable or invalid encoding"
            )
    else:
        content = shadow_content

    lines = content.splitlines()
    entries: Dict[str, PasswordAgingEntry] = {}
    password_statuses: Dict[str, PasswordStatus] = {}
    seen_usernames = set()
    valid_line_count = 0

    for line_number, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line:
            # Normalize whitespace/empty lines
            continue

        valid_line_count += 1
        fields = line.split(":")

        # Standard /etc/shadow entry has 9 colon-separated fields
        if len(fields) != 9:
            return ShadowObservation(
                source=source,
                is_malformed=True,
                error=f"Malformed shadow entry at line {line_number}: expected 9 colon-separated fields, got {len(fields)}.",
                raw_entry_count=valid_line_count,
            )

        username = fields[0]
        if not username:
            return ShadowObservation(
                source=source,
                is_malformed=True,
                error=f"Malformed shadow entry at line {line_number}: username field is empty.",
                raw_entry_count=valid_line_count,
            )

        if username in seen_usernames:
            return ShadowObservation(
                source=source,
                is_malformed=True,
                error=f"Duplicate username in shadow detected at line {line_number}.",
                raw_entry_count=valid_line_count,
            )
        seen_usernames.add(username)

        # Minimum age (field index 3)
        min_str = fields[3].strip()
        if not min_str:
            min_age = 0
        else:
            try:
                min_age = int(min_str)
            except ValueError:
                return ShadowObservation(
                    source=source,
                    is_malformed=True,
                    error=f"Malformed shadow entry at line {line_number}: non-integer minimum age.",
                    raw_entry_count=valid_line_count,
                )

        # Maximum age (field index 4)
        # Note: In standard Linux shadow(5) conventions, a maximum password age of 99999
        # (or an empty field, or numeric values >= 99999) indicates that password expiration
        # is disabled and the password never expires. We map these values semantically to
        # the UNLIMITED constant so policy evaluation treats it as an unbounded age.
        max_str = fields[4].strip()
        if not max_str or max_str == "99999":
            max_age = UNLIMITED
        else:
            try:
                max_val = int(max_str)
                if max_val >= 99999 or max_val < 0:
                    max_age = UNLIMITED
                else:
                    max_age = max_val
            except ValueError:
                return ShadowObservation(
                    source=source,
                    is_malformed=True,
                    error=f"Malformed shadow entry at line {line_number}: non-integer maximum age.",
                    raw_entry_count=valid_line_count,
                )

        # Inactivity period (field index 6)
        # In shadow(5), field 6 is the number of days after password expiration
        # before the account is locked. An empty field or -1 means not configured / disabled.
        inactive_str = fields[6].strip()
        if not inactive_str or inactive_str == "-1":
            inactive_days = None
        else:
            try:
                inactive_val = int(inactive_str)
                if inactive_val < 0:
                    return ShadowObservation(
                        source=source,
                        is_malformed=True,
                        error=f"Malformed shadow entry at line {line_number}: invalid negative inactivity period.",
                        raw_entry_count=valid_line_count,
                    )
                inactive_days = inactive_val
            except ValueError:
                return ShadowObservation(
                    source=source,
                    is_malformed=True,
                    error=f"Malformed shadow entry at line {line_number}: non-integer inactivity period.",
                    raw_entry_count=valid_line_count,
                )

        # Field 1 (password hash) is strictly discarded and never stored
        # Classify state without retaining raw password or secret hash
        pwd_field = fields[1].strip()
        if pwd_field.startswith("!"):
            pwd_status = PasswordStatus.LOCKED
        elif pwd_field == "*":
            pwd_status = PasswordStatus.DISABLED
        elif pwd_field == "":
            pwd_status = PasswordStatus.EMPTY
        else:
            pwd_status = PasswordStatus.UNLOCKED

        password_statuses[username] = pwd_status

        entry = PasswordAgingEntry(
            username=username,
            minimum_age_days=min_age,
            maximum_age=max_age,
            inactive_days=inactive_days,
        )
        entries[username] = entry

    if valid_line_count == 0:
        return ShadowObservation(
            source=source,
            raw_entry_count=0,
        )

    return ShadowObservation(
        source=source,
        entries=entries,
        password_statuses=password_statuses,
        raw_entry_count=valid_line_count,
    )


@dataclass
class CorrelatedAccount:
    """Represents an applicable account correlated between /etc/passwd and /etc/shadow."""
    username: str
    uid: int
    aging: Optional[PasswordAgingEntry] = None


@dataclass
class CorrelationResult:
    """Result of correlating passwd accounts with shadow aging data."""
    applicable_accounts: List[CorrelatedAccount] = field(default_factory=list)
    excluded_accounts: List[str] = field(default_factory=list)
    error: Optional[str] = None
    empty_source_message: Optional[str] = None


def correlate_accounts(
    passwd_obs: PasswdObservation,
    shadow_obs: ShadowObservation,
    uid_min: int = 1000,
) -> CorrelationResult:
    """
    Correlates accounts from passwd and shadow observations.
    
    Scope rules:
      - root (UID 0) is excluded.
      - Accounts with UID < uid_min are excluded.
      - Accounts with UID >= uid_min are applicable.
      - If an applicable account is missing from shadow, its aging field is None.
      - Shadow entries not in passwd are not applicable.
    """
    if passwd_obs.error or passwd_obs.is_malformed:
        err = passwd_obs.error or "Passwd source malformed."
        return CorrelationResult(error=f"Passwd observation error: {err}")

    if shadow_obs.error or shadow_obs.is_malformed:
        err = shadow_obs.error or "Shadow source malformed."
        return CorrelationResult(error=f"Shadow observation error: {err}")

    if passwd_obs.raw_entry_count == 0:
        return CorrelationResult(empty_source_message="Passwd source contains zero account records.")

    if shadow_obs.raw_entry_count == 0:
        return CorrelationResult(empty_source_message="Shadow source contains zero account records.")

    applicable: List[CorrelatedAccount] = []
    excluded: List[str] = []

    for entry in passwd_obs.entries:
        if entry.uid == 0 or entry.uid < uid_min:
            excluded.append(entry.username)
            continue

        aging_entry = shadow_obs.entries.get(entry.username)
        applicable.append(
            CorrelatedAccount(
                username=entry.username,
                uid=entry.uid,
                aging=aging_entry,
            )
        )

    return CorrelationResult(
        applicable_accounts=applicable,
        excluded_accounts=excluded,
    )


VALID_PERMIT_ROOT_LOGIN_VALUES = {
    "yes",
    "no",
    "prohibit-password",
    "without-password",
    "forced-commands-only",
}

VALID_PASSWORD_AUTHENTICATION_VALUES = {
    "yes",
    "no",
}


@dataclass
class SshdConfigObservation:
    """
    Observations gathered from an OpenSSH daemon configuration file.

    Scope Note:
      Evaluates the supplied sshd_config source and does not resolve external
      Include files in the MVP.
    """
    source: str
    permit_root_login: Optional[str] = None
    password_authentication: Optional[str] = None
    error: Optional[str] = None
    is_malformed: bool = False
    raw_line_count: int = 0
    root_scope_unresolved: bool = False
    password_scope_unresolved: bool = False


SSHObservation = SshdConfigObservation


def _open_regular_config(path: str, flags: int) -> int:
    """Reject nonregular config descriptors before reading (including FIFOs)."""
    descriptor = os.open(path, flags | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError("Configuration source is not a regular file")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def observe_sshd_config(
    sshd_config_content: Optional[str] = None,
    sshd_config_path: str = "/etc/ssh/sshd_config",
) -> SshdConfigObservation:
    """
    Collects facts from sshd_config or injected content without evaluating policy.

    Scope Note:
      Evaluates the supplied sshd_config source and does not resolve external
      Include files in the MVP.

    Parser rules:
      - Blank lines and lines starting with '#' are ignored as comments.
      - Keyword matching is case-insensitive.
      - Arguments can be separated by whitespace or '=' (per sshd_config specifications).
      - Per OpenSSH sshd_config(5): "For each keyword, the first obtained value will be used."
        The first active PermitRootLogin and PasswordAuthentication directives encountered
        determine the respective observation values.
      - Values are validated against known OpenSSH settings:
        PermitRootLogin: yes, no, prohibit-password, without-password, forced-commands-only
        PasswordAuthentication: yes, no
      - If an unrecognized value is encountered on an active directive,
        the observation is marked as malformed.
      - Unrelated directives (HostKey, Port, etc.) are strictly ignored and not retained.
      - Scans the whole source. Includes make both target scopes unresolved;
        target directives in Match blocks make their own scope unresolved.
      - Catches read/encoding errors safely; does not traverse Includes.
    """
    source = sshd_config_path

    if sshd_config_content is None:
        try:
            with open(sshd_config_path, "r", encoding="utf-8", opener=_open_regular_config) as f:
                content = f.read()
        except (OSError, UnicodeError) as e:
            return SshdConfigObservation(
                source=source,
                error="Could not read sshd_config file: unavailable or invalid encoding",
            )
    else:
        content = sshd_config_content

    lines = content.splitlines()
    raw_line_count = len(lines)

    permit_root_login: Optional[str] = None
    password_authentication: Optional[str] = None
    is_malformed = False
    error: Optional[str] = None

    conditional = False
    root_scope_unresolved = False
    password_scope_unresolved = False
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        first_token = stripped.split()[0]
        if "=" in first_token:
            keyword, rest = stripped.split("=", 1)
            keyword = keyword.strip()
            val_part = rest.strip()
        else:
            tokens = stripped.split(None, 1)
            keyword = tokens[0].strip()
            val_part = tokens[1].strip() if len(tokens) > 1 else ""
            if val_part.startswith("="):
                val_part = val_part[1:].strip()

        kw_lower = keyword.lower()
        if kw_lower == "include":
            # Includes can introduce Match blocks, even after global values.
            root_scope_unresolved = password_scope_unresolved = True
            continue
        if kw_lower == "match":
            if not val_part:
                is_malformed = True
                error = "Match directive missing criteria."
                break
            conditional = True
            continue
        if conditional:
            if kw_lower == "permitrootlogin":
                root_scope_unresolved = True
            elif kw_lower == "passwordauthentication":
                password_scope_unresolved = True
            continue
        if kw_lower == "permitrootlogin":
            if permit_root_login is None:
                if not val_part:
                    is_malformed = True
                    error = "PermitRootLogin directive missing value."
                    break

                raw_val = val_part.strip()
                if raw_val.startswith('"'):
                    if raw_val.endswith('"') and len(raw_val) >= 2:
                        val = raw_val[1:-1].strip().lower()
                    else:
                        is_malformed = True
                        error = "Mismatched double quotes in PermitRootLogin directive."
                        break
                else:
                    val = raw_val.lower()

                if val in VALID_PERMIT_ROOT_LOGIN_VALUES:
                    canonical_val = "prohibit-password" if val == "without-password" else val
                    permit_root_login = canonical_val
                else:
                    is_malformed = True
                    error = f"Invalid or unrecognized PermitRootLogin value: '{raw_val}'."
                    break

        elif kw_lower == "passwordauthentication":
            if password_authentication is None:
                if not val_part:
                    is_malformed = True
                    error = "PasswordAuthentication directive missing value."
                    break

                raw_val = val_part.strip()
                if raw_val.startswith('"'):
                    if raw_val.endswith('"') and len(raw_val) >= 2:
                        val = raw_val[1:-1].strip().lower()
                    else:
                        is_malformed = True
                        error = "Mismatched double quotes in PasswordAuthentication directive."
                        break
                else:
                    val = raw_val.lower()

                if val in VALID_PASSWORD_AUTHENTICATION_VALUES:
                    password_authentication = val
                else:
                    is_malformed = True
                    error = f"Invalid or unrecognized PasswordAuthentication value: '{raw_val}'."
                    break


    return SshdConfigObservation(
        source=source,
        permit_root_login=permit_root_login,
        password_authentication=password_authentication,
        error=error,
        is_malformed=is_malformed,
        raw_line_count=raw_line_count,
        root_scope_unresolved=root_scope_unresolved,
        password_scope_unresolved=password_scope_unresolved,
    )


observe_ssh = observe_sshd_config


@dataclass
class FileMetadataObservation:
    """
    Observations gathered from filesystem metadata via os.lstat().

    Sanitizes metadata by retaining only security-relevant attributes (UID, GID,
    permission mode, and symlink status), discarding device numbers, inode numbers,
    timestamps, and file size to eliminate host information leakage.
    """
    source: str
    uid: Optional[int] = None
    gid: Optional[int] = None
    mode: Optional[int] = None
    is_symlink: bool = False
    error: Optional[str] = None
    is_regular: Optional[bool] = None
    is_directory: Optional[bool] = None


def observe_file_metadata(path: str) -> FileMetadataObservation:
    """
    Collects filesystem metadata for a given path using os.lstat().

    Extracts only security-relevant attributes (UID, GID, permission bits, symlink status).
    Discards raw stat_result attributes (inode, device, size, timestamps) to prevent
    unnecessary host metadata leakage.
    """
    source = path
    if platform.system() != "Linux":
        return FileMetadataObservation(source=source, error="Linux filesystem metadata required")
    try:
        st = os.lstat(path)
    except OSError as e:
        return FileMetadataObservation(
            source=source,
            error=f"Could not stat file '{path}': {e.strerror or str(e)}",
        )

    is_symlink = stat.S_ISLNK(st.st_mode)
    # Extract permission and special mode bits (0o7777), discarding file-type bits
    perm_mode = stat.S_IMODE(st.st_mode)

    return FileMetadataObservation(
        source=source,
        uid=st.st_uid,
        gid=st.st_gid,
        mode=perm_mode,
        is_symlink=is_symlink,
        is_regular=stat.S_ISREG(st.st_mode),
        is_directory=stat.S_ISDIR(st.st_mode),
    )


@dataclass
class ServiceStateObservation:
    """
    Observations gathered from systemd service management for a unit.

    Sanitizes state by retaining only security-relevant attributes (service name,
    active_state, and sub_state), discarding raw command outputs, environment
    variables, process IDs, and execution timestamps.
    """
    service: str
    active_state: Optional[str] = None
    sub_state: Optional[str] = None
    error: Optional[str] = None
    load_state: Optional[str] = None


def observe_service_state(
    service: str = "sshd",
    command_output: Optional[str] = None,
    timeout_seconds: float = 5.0,
) -> ServiceStateObservation:
    """
    Observes the systemd runtime state of a given service using systemctl show.

    Executes:
      systemctl show <service> --property=ActiveState --property=SubState

    Extracts:
      ActiveState (e.g. active, inactive, failed, activating, deactivating)
      SubState (e.g. running, dead, failed, start, stop)

    Ensures information minimization:
      Discards raw CompletedProcess objects, process return codes, args, environment,
      PIDs, and timestamps.

    Args:
      service: Name of the systemd unit (default: "sshd").
      command_output: Optional pre-collected output for deterministic testing.
      timeout_seconds: Execution timeout in seconds (default: 5.0).

    Returns:
      ServiceStateObservation with active_state, sub_state, or error message.
    """
    if command_output is None:
        cmd = ["systemctl", "show", "--property=ActiveState", "--property=SubState", "--property=LoadState", "--", service]
        result = capture_command(cmd, timeout=timeout_seconds, max_output_bytes=16384)
        if result.error:
            messages = {"missing": "Command 'systemctl' not found. Ensure systemd is available.",
                        "timeout": "Service state query timed out.",
                        "decode": "Service state query output could not be decoded.",
                        "output-limit": "Service state query exceeded output limit."}
            return ServiceStateObservation(service, error=messages.get(result.error, "Service state query could not be executed."))
        if result.code != 0:
            return ServiceStateObservation(service, error="Service state query failed.")
        output = result.output
    else:
        output = command_output

    if not output or not output.strip():
        return ServiceStateObservation(
            service=service,
            error=f"Empty output received for service '{service}'.",
        )

    active_state: Optional[str] = None
    sub_state: Optional[str] = None
    load_state: Optional[str] = None

    state_keys = set()
    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip()
            if key in ("ActiveState", "SubState", "LoadState"):
                if key in state_keys:
                    return ServiceStateObservation(service, error="Ambiguous service properties")
                state_keys.add(key)
            if key == "ActiveState":
                active_state = val
            elif key == "SubState":
                sub_state = val
            elif key == "LoadState":
                load_state = val

    if not active_state or not sub_state:
        missing = []
        if active_state is None:
            missing.append("ActiveState")
        if sub_state is None:
            missing.append("SubState")
        return ServiceStateObservation(
            service=service,
            active_state=active_state,
            sub_state=sub_state,
            error=f"Incomplete service state: missing required property ({', '.join(missing)}).",
        )

    if active_state not in {"active", "inactive", "failed", "activating", "deactivating", "reloading", "maintenance", "refreshing"}:
        return ServiceStateObservation(service, error="Unrecognized service active state")
    if load_state is not None and load_state not in {"loaded", "not-found", "bad-setting", "error", "masked", "stub", "merged"}:
        return ServiceStateObservation(service, error="Unrecognized service load state")
    return ServiceStateObservation(
        service=service,
        active_state=active_state,
        sub_state=sub_state,
        load_state=load_state,
    )


@dataclass
class ServiceBootObservation:
    """Sanitized unit-file enablement facts; no subprocess output is retained."""
    service: str
    unit_file_state: Optional[str] = None
    error: Optional[str] = None


def observe_service_boot(
    service: str = "auditd",
    command_output: Optional[str] = None,
    timeout_seconds: float = 5.0,
) -> ServiceBootObservation:
    """Read UnitFileState without changing the service or its boot configuration."""
    if command_output is None:
        result = capture_command(
            ["systemctl", "show", "--property=UnitFileState", "--", service],
            timeout=timeout_seconds, max_output_bytes=16384)
        if result.error:
            messages = {"missing": "Service manager unavailable",
                        "timeout": "Service boot query timed out",
                        "decode": "Service boot query output could not be decoded",
                        "output-limit": "Service boot query exceeded output limit"}
            return ServiceBootObservation(service, error=messages.get(result.error, "Service boot query could not be executed"))
        if result.code != 0:
            return ServiceBootObservation(service, error="Service boot query failed")
        command_output = result.output
    values = [line.partition("=")[2].strip() for line in command_output.splitlines()
              if line.partition("=")[0].strip() == "UnitFileState"]
    if len(values) != 1 or not values[0]:
        return ServiceBootObservation(service, error="Incomplete or ambiguous unit-file state")
    known = {"enabled", "enabled-runtime", "disabled", "masked", "masked-runtime",
             "static", "indirect", "alias", "linked", "linked-runtime", "generated",
             "transient", "bad", "not-found"}
    if values[0] not in known:
        return ServiceBootObservation(service, error="Unrecognized unit-file state")
    return ServiceBootObservation(service, unit_file_state=values[0])



def observe_shadow_group_gid() -> Optional[int]:
    """Resolve the shadow group using the host group database, never a fixed GID."""
    try:
        import grp
        return grp.getgrnam("shadow").gr_gid
    except (ImportError, KeyError, OSError):
        return None
