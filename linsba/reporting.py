"""Offline reports rendered from the same sanitized findings as the CLI."""
import errno
import os
import tempfile
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from linsba import __version__
from linsba.models import FindingStatus
from linsba.kernel import EXTRA_SETTINGS, NETWORK_SETTINGS, SETTINGS


COLORS = {"PASS": "32", "WARN": "33", "FAIL": "31", "UNKNOWN": "36", "ERROR": "35"}


# Suggested triage priority for confirmed failures on a general-purpose host.
GUIDANCE = {
    "AUTH-001": ("High", "Additional UID 0 accounts have root privileges.", "getent passwd | awk -F: '$3 == 0 {print $1}'"),
    "AUTH-002": ("Medium", "Long-lived passwords extend exposure after disclosure.", "chage -l USER"),
    "AUTH-003": ("Medium", "Expired accounts may remain usable longer than intended.", "chage -l USER"),
    "AUTH-004": ("High", "An unlocked root password can allow direct privileged access.", "passwd -S root"),
    "SSH-001": ("High", "Direct root access bypasses individual administrator identities.", "sshd -T | grep '^permitrootlogin '"),
    "SSH-002": ("Medium", "Password authentication exposes SSH to password guessing.", "sshd -T | grep '^passwordauthentication '"),
    "SSH-003": ("High", "Unsafe ownership or permissions can expose daemon configuration.", "stat /etc/ssh/sshd_config"),
    "SSH-004": ("Medium", "Administrators may lose remote access.", "systemctl status SSH_UNIT"),
    "SERVICE-001": ("Medium", "Required services may be unavailable.", "systemctl status UNIT"),
    "SERVICE-002": ("High", "Unexpected services can expose additional network entry points.", "systemctl status UNIT"),
    "SERVICE-003": ("High", "Audit records may be lost now or after reboot.", "systemctl is-active auditd && systemctl is-enabled auditd"),
    "FW-001": ("High", "Network services may accept unwanted inbound traffic.", "nft list ruleset"),
    "SELINUX-001": ("High", "Mandatory access controls may be unavailable.", "sestatus || aa-status"),
    "SELINUX-002": ("High", "Policy violations may be logged without being blocked.", "getenforce || aa-status"),
    "FILE-001": ("High", "Unsafe permissions can allow account database changes.", "stat /etc/passwd"),
    "FILE-002": ("High", "Weak access controls can expose password hashes.", "stat /etc/shadow"),
    "FILE-004": ("High", "Unsafe permissions can expose group membership to modification.", "stat /etc/group"),
    "FILE-005": ("High", "Weak permissions can expose group credentials.", "stat /etc/gshadow"),
    "FILE-003": ("Medium", "Users may remove other users' temporary files.", "stat /tmp /var/tmp"),
}


GUIDANCE.update({
    control: ("Medium", impact, f"sysctl {name}")
    for control, name, _, _, _, impact in SETTINGS + EXTRA_SETTINGS + NETWORK_SETTINGS
})


def summarize(findings):
    counts = {status.value: 0 for status in FindingStatus}
    for finding in findings:
        counts[finding.status.value] += 1
    return {"findings": len(findings), "controls": len({f.control_id for f in findings}),
            "counts": counts}


def terminal_text(value):
    return "".join(char if char.isprintable() else ascii(char)[1:-1] for char in value)


def format_human_readable(findings, *, only_failed=False, summary=False, color=False):
    totals = summarize(findings)
    blocks = []
    if not summary:
        for finding in findings:
            if only_failed and finding.status != FindingStatus.FAIL:
                continue
            status = finding.status.value
            label = f"[{status}]"
            if color:
                label = f"\033[1;{COLORS[status]}m{label}\033[0m"
            lines = [
                f"{label} {terminal_text(str(finding.control_id))} - {terminal_text(str(finding.title))}",
                f"Expected: {terminal_text(str(finding.expected))}",
                f"Observed: {terminal_text(str(finding.observed))}",
                f"Evidence: {terminal_text(str(finding.evidence))}",
            ]
            if finding.remediation:
                lines.append(f"Remediation: {terminal_text(str(finding.remediation))}")
            blocks.append("\n".join(lines))
        if only_failed and not blocks:
            blocks.append("No failed findings in this selection.")
    counts = " | ".join(f"{status}: {count}" for status, count in totals["counts"].items())
    blocks.append(f"Audit Summary: {totals['findings']} finding(s) across "
                  f"{totals['controls']} control(s) | {counts}")
    return "\n\n".join(blocks)


def finding_html(finding):
    status = finding.status.value
    fields = [("Observed", finding.observed), ("Expected", finding.expected),
              ("Evidence", finding.evidence), ("Remediation", finding.remediation)]
    guidance = GUIDANCE.get(finding.control_id)
    if guidance and status != "PASS":
        severity, impact, verification = guidance
        if status == "FAIL":
            fields.extend([("Severity", severity), ("Potential impact", impact)])
        fields.append(("Verify", verification))
    body = "".join(f"<dt>{label}</dt><dd>{escape(str(value))}</dd>"
                   for label, value in fields if value is not None)
    opened = "" if status == "PASS" else " open"
    return f"""<details{opened}><summary><span class="{status}">{status}</span>
    <code>{escape(str(finding.control_id))}</code> {escape(str(finding.title))}</summary>
    <dl>{body}</dl></details>"""


def render_html(findings, *, category=None, only_failed=False, summary=False, policy_id=None):
    totals = summarize(findings)
    counts = totals["counts"]
    timestamp = datetime.now(timezone.utc).strftime("%d %b %Y · %H:%M UTC")
    scope = escape(category.upper()) if category else "All categories"
    if policy_id:
        scope += " / Policy " + escape(policy_id[:12])
    metrics = "".join(f'<li class="{key}"><strong>{value}</strong>{key}</li>'
                      for key, value in counts.items())
    segments = "".join(f'<i class="{key}" style="flex:{count}"></i>'
                       for key, count in counts.items() if count)
    sections = []
    if not summary:
        for status in ("FAIL", "ERROR", "UNKNOWN", "WARN", "PASS"):
            if not counts[status] or (only_failed and status != "FAIL"):
                continue
            rows = "".join(finding_html(f) for f in findings if f.status.value == status)
            sections.append(f"<section><h2>{status} · {counts[status]}</h2>{rows}</section>")
        if not sections:
            sections.append("<p>No matching findings.</p>")
    view = "Summary only" if summary else ("Failed findings only" if only_failed else "All findings")
    note = ""
    if not summary and any(f.status != FindingStatus.PASS and
                           (not only_failed or f.status == FindingStatus.FAIL) for f in findings):
        note = ("<p>Severity estimates apply to confirmed failures. Verification examples use "
                "default paths. Substitute the audited paths, account and service names.</p>")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>LINSBA · Linux security audit</title><style>
*{{box-sizing:border-box}}
body{{margin:0;background:#f4f6f8;color:#162b3b;font:16px/1.55 system-ui,sans-serif}}
main{{max-width:980px;margin:auto;padding:36px 5%}}
header{{background:#102b3c;color:white;padding:26px;border-radius:14px}}
header b,code,h2,li,summary span{{font:600 13px/1.6 ui-monospace,monospace;letter-spacing:.04em}}
header b{{color:#70dfcc}}h1{{margin:10px 0;font-size:clamp(24px,4vw,38px);line-height:1.2}}
header p{{margin:6px 0;color:#d0dfe8}}
ul{{display:flex;list-style:none;padding:16px 0;margin:0;justify-content:space-around}}
li{{text-align:center;font-size:clamp(10px,2vw,13px)}}strong{{display:block;font:700 28px system-ui}}
.PASS{{color:#08745e}}.FAIL{{color:#b0293d}}.WARN{{color:#915300}}
.UNKNOWN{{color:#425d88}}.ERROR{{color:#853495}}
.bar{{display:flex;gap:3px}}i{{background:currentColor;height:7px;border-radius:3px}}
h2{{margin:28px 0 8px}}details{{background:white;border:1px solid #d9e1e7;border-radius:8px;margin:6px 0;overflow-wrap:anywhere}}
summary{{cursor:pointer;padding:14px;font-weight:600}}summary span,code{{display:inline-block;min-width:82px}}
code{{color:#506780;min-width:108px}}dl{{display:grid;grid-template-columns:135px 1fr;gap:10px;padding:16px;margin:0;border-top:1px solid #e1e8ed}}
dt{{font-weight:600}}dd{{margin:0;white-space:pre-wrap}}footer{{margin-top:26px;color:#486073;font-size:14px}}
@media(max-width:560px){{dl{{display:block}}dd{{margin-bottom:10px}}main{{padding:16px 3%}}}}
@media print{{body,header{{background:white;color:black}}header p,header b{{color:black}}details{{break-inside:avoid}}details::details-content{{content-visibility:visible}}}}
</style></head><body><main>
<header><b>LINSBA / v{escape(__version__)}</b><h1>Linux security audit</h1>
<p>{scope} · {totals['controls']} controls · {totals['findings']} findings</p>
<p>{timestamp} · {view}</p></header>
<ul>{metrics}</ul><div class="bar" aria-hidden="true">{segments}</div>
{''.join(sections)}
<footer>{note}Counts cover the selected scope. UNKNOWN means there was insufficient evidence to decide.</footer>
</main></body></html>"""


def save_report(path, content):
    """Publish a complete, owner-only file without replacing an existing path."""
    path_str = os.fspath(path)
    if not isinstance(path_str, str):
        raise ValueError("output path must be a string path")
    separators = tuple(sep for sep in (os.sep, os.altsep) if sep)
    if (
        not path_str
        or "\x00" in path_str
        or path_str.endswith(separators)
        or os.path.basename(path_str) in ("", ".", "..")
    ):
        raise ValueError("output path must name a file")
    path = Path(path_str)
    if not isinstance(content, str):
        raise ValueError("report content must be text")
    data = (content + "\n").encode("utf-8")
    if os.path.lexists(path):
        raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), path_str)
    stream = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(data)
        if os.name == "nt":
            # Windows rename refuses existing destinations. POSIX rename replaces them.
            os.rename(temporary, path)
        else:
            os.link(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
