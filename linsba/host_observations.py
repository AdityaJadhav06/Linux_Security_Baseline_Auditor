"""Read-only Linux firewall and MAC observations with bounded, sanitized I/O."""
import json
import os
import platform
import re
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

from linsba.commands import capture_command
from linsba.observations import observe_service_state


@dataclass
class FirewallObservation:
    backend: str
    active: Optional[bool] = None
    available: bool = True
    error: Optional[str] = None


@dataclass
class MacObservation:
    backend: str
    enabled: Optional[bool] = None
    enforcing: Optional[bool] = None
    error: Optional[str] = None


def _query(args: Sequence[str]) -> Tuple[Optional[int], str, Optional[str], bool]:
    """Never return stderr, exception text, arguments or process objects."""
    result = capture_command(args, env={**os.environ, "LC_ALL": "C"})
    if result.error == "missing":
        return None, "", None, False
    if result.error:
        errors = {"timeout": "Query timed out", "output-limit": "Query exceeded output limit",
                  "decode": "Query output could not be decoded"}
        return None, "", errors.get(result.error, "Query unavailable"), True
    return result.code, result.output, None, True


def parse_firewall_state(backend: str, output: str, returncode: int = 0) -> FirewallObservation:
    """Parse only supported status formats; full rules/addresses never escape."""
    if backend == "ufw" and returncode == 0:
        states = re.findall(r"^Status: (active|inactive)$", output, re.MULTILINE)
        if len(states) == 1:
            return FirewallObservation(backend, states[0] == "active")
    elif backend == "firewalld":
        if returncode == 0 and output.strip() == "running":
            return FirewallObservation(backend, True)
        # NOT_RUNNING is a documented state code. Some releases send their
        # explanation only to stderr, which is deliberately not retained.
        if returncode == 252 and output.strip() in ("", "not running"):
            return FirewallObservation(backend, False)
    elif backend == "nftables" and returncode == 0:
        try:
            data = json.loads(output)
            entries = data["nftables"]
            if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
                raise ValueError()
            # A table or detached chain alone does not establish active filtering.
            chains = [e["chain"] for e in entries if "chain" in e]
            if not all(isinstance(c, dict) for c in chains):
                raise ValueError()
            rules = [e["rule"] for e in entries if "rule" in e]
            if not all(isinstance(r, dict) and isinstance(r.get("expr"), list) for r in rules):
                raise ValueError()
            chain_map = {(c.get("family"), c.get("table"), c.get("name")): c for c in chains}

            def has_restrictive_verdict(start):
                pending = [start]
                visited = set()
                while pending:
                    key = pending.pop()
                    if key in visited:
                        continue
                    visited.add(key)
                    for rule in rules:
                        if (rule.get("family"), rule.get("table"), rule.get("chain")) != key:
                            continue
                        for expr in rule["expr"]:
                            if not isinstance(expr, dict):
                                raise ValueError()
                            if any(action in expr for action in ("drop", "reject")):
                                return True
                            for action in ("jump", "goto"):
                                if action in expr:
                                    target = expr[action]
                                    if not isinstance(target, dict) or not isinstance(target.get("target"), str):
                                        raise ValueError()
                                    next_key = (key[0], key[1], target["target"])
                                    if next_key not in chain_map:
                                        raise ValueError()
                                    pending.append(next_key)
                            if not set(expr).issubset({"accept", "jump", "goto", "return", "counter", "match", "log", "limit", "quota", "comment"}):
                                raise ValueError()
                return False

            active = False
            for chain in chains:
                if (chain.get("type") != "filter" or chain.get("hook") != "input"
                        or chain.get("family") not in ("ip", "ip6", "inet")):
                    continue
                if not chain.get("table") or not chain.get("name") or chain.get("policy") not in ("accept", "drop"):
                    raise ValueError()
                if chain["policy"] == "drop" or has_restrictive_verdict((chain["family"], chain["table"], chain["name"])):
                    active = True
            return FirewallObservation(backend, active)
        except (ValueError, KeyError, TypeError):
            pass
    return FirewallObservation(backend, error="Firewall status query failed or was unrecognized")


def observe_firewalls() -> List[FirewallObservation]:
    if platform.system() != "Linux":
        return [FirewallObservation(b, error="Linux host required") for b in ("ufw", "firewalld", "nftables")]
    observations = []
    for backend, args in (("ufw", ["ufw", "status"]),
                          ("firewalld", ["firewall-cmd", "--state"]),
                          ("nftables", ["nft", "--json", "list", "ruleset"])):
        if backend == "firewalld":
            # A stopped service may leave firewall-cmd waiting on D-Bus.
            # Confirm no D-Bus owner too: the daemon could be running manually.
            daemon = observe_service_state(service="firewalld")
            if (not daemon.error and daemon.active_state in ("inactive", "failed")
                    and daemon.sub_state and daemon.load_state == "loaded"):
                owner = capture_command(
                    ["busctl", "--system", "call", "org.freedesktop.DBus",
                     "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner",
                     "s", "org.fedoraproject.FirewallD1"],
                    max_output_bytes=1024, env={**os.environ, "LC_ALL": "C"})
                if not owner.error and owner.code == 0 and owner.output.strip() == "b false":
                    observations.append(FirewallObservation(backend, False))
                    continue
        code, output, error, available = _query(args)
        if error or not available:
            observations.append(FirewallObservation(backend, available=available, error=error))
        else:
            observations.append(parse_firewall_state(backend, output, code))
    return observations


def _read_fact(path: str) -> Tuple[Optional[str], Optional[str]]:
    try:
        with open(path, encoding="utf-8") as stream:
            return stream.read(), None
    except FileNotFoundError:
        return None, "missing"
    except (OSError, UnicodeError):
        return None, "unreadable"


def parse_apparmor(enabled: str, profiles: Optional[str]) -> MacObservation:
    flag = enabled.strip()
    if flag == "N":
        return MacObservation("apparmor", False, False)
    if flag != "Y" or profiles is None:
        return MacObservation("apparmor", error="AppArmor state incomplete")
    modes = []
    for line in profiles.splitlines():
        match = re.fullmatch(r".+ \((enforce|complain|kill|unconfined|prompt)\)", line)
        if not match:
            return MacObservation("apparmor", True, error="Unrecognized AppArmor profile mode")
        modes.append(match[1])
    return MacObservation("apparmor", True, bool(modes) and all(m in ("enforce", "kill") for m in modes))


def observe_mac() -> List[MacObservation]:
    if platform.system() != "Linux":
        return [MacObservation(b, error="Linux host required") for b in ("selinux", "apparmor")]
    lsm_text, lsm_error = _read_fact("/sys/kernel/security/lsm")
    loaded = set(lsm_text.strip().split(",")) if not lsm_error and lsm_text.strip() else None
    selinux, error = _read_fact("/sys/fs/selinux/enforce")
    if error == "missing":
        se = MacObservation("selinux", False, False) if loaded is not None and "selinux" not in loaded else MacObservation("selinux", error="SELinux runtime state unavailable")
    elif error or selinux.strip() not in ("0", "1"):
        se = MacObservation("selinux", error="SELinux runtime state unavailable")
    else:
        se = MacObservation("selinux", True, selinux.strip() == "1")
    flag, error = _read_fact("/sys/module/apparmor/parameters/enabled")
    if error == "missing":
        aa = MacObservation("apparmor", False, False) if loaded is not None and "apparmor" not in loaded else MacObservation("apparmor", error="AppArmor runtime state unavailable")
    elif error:
        aa = MacObservation("apparmor", error="AppArmor runtime state unavailable")
    else:
        profiles, _ = _read_fact("/sys/kernel/security/apparmor/profiles") if flag.strip() == "Y" else (None, None)
        aa = parse_apparmor(flag, profiles)
    return [se, aa]
