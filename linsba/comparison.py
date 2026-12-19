"""Compare saved audit findings without collecting any host observations."""
import json
import re
from collections import Counter
from html import escape

from linsba import __version__
from linsba.json_input import read_json
from linsba.models import FindingStatus
from linsba.reporting import terminal_text

LIMIT = 32 * 1024 * 1024
OUTCOMES = ("new_failure", "persistent_failure", "newly_unverifiable", "removed",
            "added", "resolved", "changed", "unchanged")
UNVERIFIED = {"UNKNOWN", "ERROR"}


def load_report(path):
    """Bound reads and reject streams, summaries and duplicate identities."""
    rows = read_json(path, LIMIT)
    if not isinstance(rows, list) or not rows:
        raise ValueError("expected a nonempty audit array. Use audit --json without filters")
    indexed = {}
    for number, row in enumerate(rows, 1):
        if not isinstance(row, dict) or not isinstance(row.get("details"), dict):
            raise ValueError(f"invalid finding at row {number}")
        control = row.get("control_id")
        if not isinstance(control, str) or not re.fullmatch(r"[A-Z]+-[0-9]{3}", control):
            raise ValueError(f"invalid control ID at row {number}")
        if row.get("status") not in tuple(status.value for status in FindingStatus):
            raise ValueError(f"invalid status at row {number}")
        if not all(isinstance(row.get(field), str) for field in ("title", "observed", "expected", "evidence")):
            raise ValueError(f"incomplete finding at row {number}")
        remediation = row.get("remediation")
        if remediation is not None and not isinstance(remediation, str):
            raise ValueError(f"invalid remediation at row {number}")
        policy_id = row.get("policy_id")
        if policy_id is not None and (not isinstance(policy_id, str) or not re.fullmatch("[0-9a-f]{64}", policy_id)):
            raise ValueError(f"invalid policy identifier at row {number}")
        target = target_name(control, row["details"])
        text_fields = [target, row["title"], row["observed"], row["expected"], row["evidence"]]
        if remediation is not None:
            text_fields.append(remediation)
        try:
            "".join(text_fields).encode("utf-8")
        except UnicodeError as exc:
            raise ValueError(f"invalid Unicode at row {number}") from exc
        key = (control, target)
        if key in indexed:
            raise ValueError(f"ambiguous duplicate target for {control} at row {number}")
        indexed[key] = row
    return indexed


def target_name(control, details):
    if control in ("AUTH-002", "AUTH-003"):
        # A control-wide collection failure or empty scope has no username.
        if "username" not in details and any(k in details for k in ("error", "empty_source", "applicable_count")):
            return ""
        field = "username"
    elif control.startswith("SERVICE-") or control == "SSH-004":
        field = "service"
    elif control.startswith("FILE-") or control in ("SSH-001", "SSH-002", "SSH-003", "AUTH-001"):
        field = "source"
    else:
        return ""
    target = details.get(field)
    if not isinstance(target, str) or not target.strip():
        raise ValueError(f"missing {field} for {control}")
    return target


def outcome(before, after):
    if before is None:
        return "added"
    if after is None:
        return "removed"
    if after == "FAIL":
        return "persistent_failure" if before == "FAIL" else "new_failure"
    if after in UNVERIFIED and before not in UNVERIFIED:
        return "newly_unverifiable"
    if before == "FAIL" and after == "PASS":
        return "resolved"
    return "unchanged" if before == after else "changed"


def compare(before, after):
    policies = set()
    for report in (before, after):
        for row in report.values():
            policy_id = row.get("policy_id")
            if policy_id is not None and (not isinstance(policy_id, str) or not re.fullmatch("[0-9a-f]{64}", policy_id)):
                raise ValueError("invalid policy identifier")
            policies.add(policy_id)
    if len(policies) > 1:
        raise ValueError("policy mismatch. Compare two reports generated with the same policy")
    changes = []
    for key in sorted(before.keys() | after.keys()):
        previous = before.get(key, {})
        current = after.get(key, {})
        old = previous.get("status")
        new = current.get("status")
        changes.append({"control_id": key[0], "target": key[1], "title": (current or previous)["title"],
                        "before": old, "after": new, "outcome": outcome(old, new)})
    changes.sort(key=lambda change: OUTCOMES.index(change["outcome"]))
    counts = Counter(change["outcome"] for change in changes)
    statuses = {row["after"] for row in changes}
    code = 0
    if "FAIL" in statuses:
        code = 1
    elif statuses & UNVERIFIED or counts["removed"] or counts["added"]:
        code = 2
    return {"counts": {label: counts[label] for label in OUTCOMES},
            "unverified_after": sum(row["after"] in UNVERIFIED for row in changes),
            "changes": changes}, code


def render_comparison(result, fmt):
    if fmt == "json":
        return json.dumps(result, indent=2, allow_nan=False)
    if fmt not in ("text", "html"):
        raise ValueError(f"unsupported comparison format: {fmt!r}")
    counts = result["counts"]
    visible = [row for row in result["changes"] if row["outcome"] != "unchanged"]
    summary = " | ".join(f"{key.replace('_', ' ').capitalize()}: {count}" for key, count in counts.items())
    coverage = f"Unverified after audit: {result['unverified_after']}"
    lines = []
    for row in visible:
        target = row["target"] or row["title"]
        before = row["before"] or "-"
        after = row["after"] or "-"
        label = row["outcome"].replace("_", " ")
        if fmt == "text":
            control = terminal_text(str(row["control_id"]))
            transition = f"{terminal_text(str(before))} -> {terminal_text(str(after))}"
            lines.append(f"{control}  {terminal_text(str(target))}  {transition}  ({terminal_text(str(label))})")
        else:
            lines.append(
                f"<tr><td>{escape(str(row['control_id']))}</td><td>{escape(str(target))}</td>"
                f"<td>{escape(str(before))}</td><td>{escape(str(after))}</td><td>{escape(str(label))}</td></tr>"
            )
    if fmt == "text":
        return "\n".join([
            "LINSBA audit comparison",
            terminal_text(summary),
            terminal_text(coverage),
            "",
            *(lines or ["No status or scope changes."]),
        ])
    cards = "".join(
        f"<li><b>{escape(str(count))}</b> {escape(str(key).replace('_', ' '))}</li>"
        for key, count in counts.items()
    )
    body = "".join(lines) or '<tr><td colspan="5">No status or scope changes.</td></tr>'
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>LINSBA audit comparison</title><style>
body{{background:#f4f6f8;color:#162b3b;font:16px/1.5 system-ui;margin:4% auto;width:92%;max-width:990px}}
header{{background:#102b3c;color:#70dfcc;padding:24px;border-radius:12px;font-weight:bold}}
h1{{color:white;margin:4px 0}}ul{{display:grid;grid-template-columns:repeat(4,1fr);padding:0;gap:8px}}
li{{background:white;list-style:none;padding:12px;border-radius:6px}}b{{display:block;font-size:26px}}
div{{overflow:auto}}table{{background:white;border-collapse:collapse;width:100%;text-align:left}}
th,td{{padding:12px;border-bottom:1px solid #dce4ec;overflow-wrap:anywhere}}th{{background:#deebe9}}
@media(max-width:620px){{ul{{grid-template-columns:1fr 1fr}}th,td{{padding:6px}}}}
</style></head><body><header>LINSBA / v{escape(__version__)}<h1>Audit comparison</h1></header>
<ul>{cards}</ul><p>{escape(coverage)}</p><h2>Changes and persistent failures</h2><div><table>
<thead><tr><th>Control</th><th>Target</th><th>Before</th><th>After</th><th>Outcome</th></tr></thead>
<tbody>{body}</tbody></table></div>
<p>A dash means the finding was absent. Only a verified FAIL to PASS transition counts as resolved.</p>
</body></html>"""
