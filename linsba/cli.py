"""Command-line interface for the Linux Security Baseline Auditor."""

import argparse
import json
import os
import sys
from typing import List, Optional, Sequence

from linsba import __version__
from linsba.config import Policy, load_policy, read_example_policy
from linsba.policies import DEFAULT_PROHIBITED_SERVICES
from linsba.kernel import NETWORK_SETTINGS, check_kernel, check_settings
from linsba.host_checks import check_group_files
from linsba.comparison import compare, load_report, render_comparison
from linsba.reporting import format_human_readable, render_html, save_report, summarize
from linsba.checks import (
    check_auth_inactive_accounts,
    check_auth_password_age,
    check_auth_root_state,
    check_auth_uid_zero,
    check_audit_daemon,
    check_required_services,
    check_prohibited_services,
    check_ssh_config_permissions,
    check_ssh_password_auth,
    check_ssh_root_login,
    check_ssh_service,
)
from linsba.host_checks import check_firewall, check_mac, check_system_files, check_temp_directories
from linsba.host_observations import FirewallObservation, MacObservation
from linsba.models import Finding, FindingStatus
from linsba.observations import (
    FileMetadataObservation,
    ServiceStateObservation,
    ServiceBootObservation,
    correlate_accounts,
    observe_passwd,
    observe_service_state,
    observe_shadow,
    observe_sshd_config,
)


def run_audit(
    passwd_path: str = "/etc/passwd",
    shadow_path: str = "/etc/shadow",
    uid_min: int = 1000,
    sshd_config_path: str = "/etc/ssh/sshd_config",
    passwd_content: Optional[str] = None,
    shadow_content: Optional[str] = None,
    sshd_config_content: Optional[str] = None,
    sshd_metadata_observation: Optional[FileMetadataObservation] = None,
    ssh_service_observation: Optional[ServiceStateObservation] = None,
    required_services: Optional[Sequence[str]] = None,
    required_services_observations: Optional[Sequence[ServiceStateObservation]] = None,
    prohibited_services: Optional[Sequence[str]] = None,
    prohibited_services_observations: Optional[Sequence[ServiceStateObservation]] = None,
    audit_daemon_runtime: Optional[ServiceStateObservation] = None,
    audit_daemon_boot: Optional[ServiceBootObservation] = None,
    firewall_observations: Optional[Sequence[FirewallObservation]] = None,
    mac_observations: Optional[Sequence[MacObservation]] = None,
    passwd_metadata: Optional[FileMetadataObservation] = None,
    shadow_metadata: Optional[FileMetadataObservation] = None,
    shadow_gid: Optional[int] = None,
    temp_paths: Sequence[str] = ("/tmp", "/var/tmp"),
    temp_observations: Optional[Sequence[FileMetadataObservation]] = None,
    ssh_service_name: Optional[str] = None,
    include_kernel: bool = False,
    extended: bool = False,
    policy: Optional[Policy] = None,
) -> List[Finding]:
    """
    Execute all active controls for the baseline audit.
    
    Orchestration flow:
      1. Observe passwd database.
      2. Observe shadow database.
      3. Observe sshd configuration.
      4. Correlate accounts against configured boundary (uid_min).
      5. Evaluate AUTH-001 (UID 0 accounts).
      6. Evaluate AUTH-002 (Password aging).
      7. Evaluate AUTH-003 (Inactive accounts).
      8. Evaluate AUTH-004 (Root account state and locked password).
      9. Evaluate SSH-001 (Root SSH login).
      10. Evaluate SSH-002 (SSH password authentication).
      11. Evaluate SSH-003 (SSH configuration file permissions and ownership).
      12. Evaluate SSH-004 (SSH service state).
      13. Evaluate SERVICE-001 (Required services state).
      14. Evaluate SERVICE-002 (Prohibited services state).
      15. Evaluate SERVICE-003 (Audit daemon runtime and boot enablement).
    """
    if policy is not None:
        if extended or include_kernel or required_services is not None or prohibited_services is not None:
            raise ValueError("policy owns profile and service selection")
        extended = policy.profile == "extended"
        include_kernel = policy.profile == "kernel"
        prohibited_services = DEFAULT_PROHIBITED_SERVICES + policy.prohibit_services
        if ssh_service_name and ssh_service_name.removesuffix(".service") in prohibited_services:
            raise ValueError("the selected SSH service is prohibited by policy")
    thresholds = policy or Policy()
    passwd_obs = observe_passwd(passwd_content=passwd_content, passwd_path=passwd_path)
    shadow_obs = observe_shadow(shadow_content=shadow_content, shadow_path=shadow_path)
    sshd_obs = observe_sshd_config(sshd_config_content=sshd_config_content, sshd_config_path=sshd_config_path)
    correlation = correlate_accounts(passwd_obs=passwd_obs, shadow_obs=shadow_obs, uid_min=uid_min)

    findings: List[Finding] = []
    # Phase 1: AUTH-001
    findings.extend(check_auth_uid_zero(observation=passwd_obs))
    # Phase 2: AUTH-002
    findings.extend(check_auth_password_age(correlation=correlation, min_days_required=thresholds.min_days,
                                            max_days_required=thresholds.max_days))
    # Phase 3: AUTH-003
    findings.extend(check_auth_inactive_accounts(correlation=correlation,
                                                max_inactive_days=thresholds.max_inactive_days))
    # Phase 4: AUTH-004
    findings.extend(check_auth_root_state(passwd_obs=passwd_obs, shadow_obs=shadow_obs))
    # Phase 5: SSH-001
    findings.extend(check_ssh_root_login(sshd_obs=sshd_obs))
    # Phase 6: SSH-002
    findings.extend(check_ssh_password_auth(sshd_obs=sshd_obs))
    # Phase 7: SSH-003
    findings.extend(
        check_ssh_config_permissions(
            sshd_config_path=sshd_config_path,
            observation=sshd_metadata_observation,
        )
    )
    # Phase 8: SSH-004. One runtime snapshot is shared with SERVICE-001.
    if ssh_service_observation is None:
        selected_name = ssh_service_name or "sshd"
        if required_services_observations is not None:
            ssh_service_observation = next(
                (obs for obs in required_services_observations if obs.service == selected_name), None)
            if ssh_service_observation is None and ssh_service_name is None:
                ssh_service_observation = next(
                    (obs for obs in required_services_observations if obs.service == "ssh"), None)
        if ssh_service_observation is None:
            ssh_service_observation = observe_service_state(service=selected_name)
            if ssh_service_name is None and ssh_service_observation.load_state == "not-found":
                alternate = observe_service_state(service="ssh")
                if not alternate.error and alternate.load_state == "loaded":
                    ssh_service_observation = alternate
                else:
                    ssh_service_observation = ServiceStateObservation(
                        service="sshd", error="No installed SSH service unit could be verified")
    elif ssh_service_name is not None and ssh_service_observation.service != ssh_service_name:
        ssh_service_observation = ServiceStateObservation(
            service=ssh_service_name, error="Injected SSH service identity does not match configured unit")
    if required_services is None:
        required_services = [ssh_service_observation.service]
        if policy:
            required_services.extend(policy.require_services)
    findings.extend(
        check_ssh_service(
            service=ssh_service_observation.service,
            observation=ssh_service_observation,
        )
    )
    # Phase 9: SERVICE-001
    req_obs = required_services_observations
    if req_obs is None:
        effective_services = list(required_services) if required_services is not None else ["sshd"]
        seen = set()
        deduped_services = []
        for s in effective_services:
            if s not in seen:
                seen.add(s)
                deduped_services.append(s)

        if ssh_service_observation is not None:
            if set(deduped_services) == {ssh_service_observation.service}:
                req_obs = [ssh_service_observation]
            else:
                collected = []
                for s in deduped_services:
                    if s == ssh_service_observation.service:
                        collected.append(ssh_service_observation)
                    else:
                        collected.append(observe_service_state(service=s))
                req_obs = collected

    findings.extend(
        check_required_services(
            required_services=required_services,
            observations=req_obs,
        )
    )
    # Phase 10: SERVICE-002
    findings.extend(check_prohibited_services(
        prohibited_services=prohibited_services,
        observations=prohibited_services_observations,
    ))
    # Phase 11: SERVICE-003
    findings.extend(check_audit_daemon(audit_daemon_runtime, audit_daemon_boot))
    # Phases 12-17: firewall, MAC, system files, temporary directories.
    findings.extend(check_firewall(firewall_observations))
    findings.extend(check_mac(mac_observations))
    findings.extend(check_system_files(passwd_path, shadow_path, passwd_metadata, shadow_metadata, shadow_gid))
    findings.extend(check_temp_directories(temp_paths, temp_observations))
    if include_kernel or extended:
        findings.extend(check_kernel(extended=extended))
    if extended:
        findings.extend(check_settings(NETWORK_SETTINGS))
        findings.extend(check_group_files())
    if policy:
        identifier = policy.fingerprint(uid_min)
        for finding in findings:
            finding.policy_id = identifier
    return findings


def determine_exit_code(findings: List[Finding]) -> int:
    """
    Calculate the CLI exit code based on finding statuses:
      0: All findings are PASS or WARN.
      1: At least one finding is FAIL.
      2: UNKNOWN or ERROR occurred (and no FAIL).
    """
    statuses = {f.status for f in findings}
    if FindingStatus.FAIL in statuses:
        return 1
    if FindingStatus.UNKNOWN in statuses or FindingStatus.ERROR in statuses:
        return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construct argument parser for linsba CLI."""
    parser = argparse.ArgumentParser(
        prog="linsba",
        description="Linux Security Baseline Auditor",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit_parser = subparsers.add_parser("audit", help="Run security baseline audit")
    compare_parser = subparsers.add_parser("compare", help="Compare two saved JSON audits")
    compare_parser.add_argument("before", help="Earlier audit JSON file")
    compare_parser.add_argument("after", help="Later audit JSON file")
    example_parser = subparsers.add_parser(
        "example-policy",
        help="Print or write the bundled example version 1 policy JSON",
    )
    example_parser.add_argument("-o", "--output", metavar="FILE", help="Create a new UTF-8 policy JSON file")
    for command in (audit_parser, compare_parser):
        formats = command.add_mutually_exclusive_group()
        formats.add_argument("--json", dest="format", action="store_const", const="json",
                             help="Alias for --format json")
        formats.add_argument("--format", choices=("text", "json", "html"), help="Report format (default: infer .json or .html from filename, otherwise text)")
        command.add_argument("-o", "--output", metavar="FILE", help="Create a new UTF-8 report file")
    audit_parser.add_argument("--category", type=str.lower,
                              choices=("auth", "ssh", "service", "fw", "selinux", "file", "kernel", "net"),
                              help="Limit reported findings and exit status to one category")
    audit_parser.add_argument("--policy", metavar="FILE", help="Load a version 1 JSON audit policy")
    audit_parser.add_argument("--include-kernel", action="store_true",
                              help="Add six runtime kernel checks to the baseline")
    audit_parser.add_argument("--extended", action="store_true",
                              help="Use the 35-control general-purpose host profile")
    view = audit_parser.add_mutually_exclusive_group()
    view.add_argument("--only-failed", action="store_true", help="Show FAIL rows only, keeping the full exit status")
    view.add_argument("--summary", action="store_true", help="Show counts only")
    audit_parser.add_argument("--no-color", action="store_true", help="Disable terminal colors")
    audit_parser.add_argument(
        "--passwd-path",
        default="/etc/passwd",
        help="Path to passwd file (default: /etc/passwd)",
    )
    audit_parser.add_argument(
        "--shadow-path",
        default="/etc/shadow",
        help="Path to shadow file (default: /etc/shadow)",
    )
    audit_parser.add_argument(
        "--uid-min",
        type=int,
        default=1000,
        help="Configurable auditor UID boundary for applicable account scope (default: 1000)",
    )
    audit_parser.add_argument(
        "--sshd-config-path",
        default="/etc/ssh/sshd_config",
        help="Path to sshd_config file (default: /etc/ssh/sshd_config)",
    )

    audit_parser.add_argument(
        "--temp-paths",
        nargs="+",
        default=["/tmp", "/var/tmp"],
        metavar="PATH",
        help="Temporary directories to audit for ownership and sticky bit (default: /tmp /var/tmp)",
    )
    audit_parser.add_argument(
        "--ssh-service",
        default=None,
        metavar="UNIT",
        help="SSH service unit (default: detect installed sshd, then ssh)",
    )

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command != "example-policy" and args.format is None:
        extension = os.path.splitext(args.output or "")[1].lower()
        args.format = {".html": "html", ".json": "json"}.get(extension, "text")

    if args.command == "example-policy":
        try:
            report = read_example_policy()
        except (OSError, UnicodeError, ValueError) as exc:
            parser.error(f"could not load example policy: {exc}")
        code = 0
    elif args.command == "compare":
        try:
            result, code = compare(load_report(args.before), load_report(args.after))
        except (ValueError, OSError) as exc:
            parser.error(f"could not compare reports: {exc}")
        report = render_comparison(result, args.format)
    else:
        policy = None
        if args.policy is not None:
            if args.include_kernel or args.extended:
                parser.error("--policy selects the profile. Omit --extended and --include-kernel")
            try:
                policy = load_policy(args.policy)
            except (ValueError, OSError) as exc:
                parser.error(f"could not load policy: {exc}")
            if args.ssh_service and args.ssh_service.removesuffix(".service") in (
                    DEFAULT_PROHIBITED_SERVICES + policy.prohibit_services):
                parser.error("the selected SSH service is prohibited by policy")
            if ((args.category == "net" and policy.profile != "extended") or
                    (args.category == "kernel" and policy.profile == "baseline")):
                parser.error("category is outside the selected policy profile")
        if args.include_kernel and args.category not in (None, "kernel"):
            parser.error("--include-kernel conflicts with a non-kernel category")
        if args.category == "kernel":
            findings = check_kernel(extended=policy.profile == "extended" if policy else args.extended)
        elif args.category == "net":
            findings = check_settings(NETWORK_SETTINGS)
        else:
            findings = run_audit(
                passwd_path=args.passwd_path,
                shadow_path=args.shadow_path,
                uid_min=args.uid_min,
                sshd_config_path=args.sshd_config_path,
                temp_paths=args.temp_paths,
                ssh_service_name=args.ssh_service,
                include_kernel=args.include_kernel,
                extended=args.extended,
                policy=policy,
            )

        if args.category:
            prefix = args.category.upper() + "-"
            findings = [f for f in findings if f.control_id.startswith(prefix)]
            if not findings:
                parser.error("no findings were returned for the selected category")

        policy_id = policy.fingerprint(args.uid_min) if policy else None
        if policy_id and args.category in ("kernel", "net"):
            for finding in findings:
                finding.policy_id = policy_id
        if args.format == "json":
            rows = [f.to_dict() for f in findings if not args.only_failed or f.status == FindingStatus.FAIL]
            payload = summarize(findings) if args.summary else rows
            if policy_id and args.summary:
                payload["policy_id"] = policy_id
            report = json.dumps(payload, indent=2, allow_nan=False)
        elif args.format == "html":
            report = render_html(findings, category=args.category, only_failed=args.only_failed,
                                 summary=args.summary, policy_id=policy_id)
        else:
            color = (args.output is None and not args.no_color and "NO_COLOR" not in os.environ
                     and os.environ.get("TERM") != "dumb" and sys.stdout.isatty())
            report = format_human_readable(findings, only_failed=args.only_failed,
                                           summary=args.summary, color=color)
            if policy_id:
                report = f"Policy: {policy.profile} / {policy_id[:12]}\n{report}"
        code = determine_exit_code(findings)

    try:
        if args.output is not None:
            save_report(args.output, report)
        else:
            print(report)
    except FileExistsError:
        parser.error("report already exists. Choose a new output path")
    except (OSError, UnicodeError, ValueError) as exc:
        parser.error(f"could not write report: {exc}")

    return code


if __name__ == "__main__":
    sys.exit(main())
