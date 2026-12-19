"""Versioned audit policies. No shell commands or path expansion."""
from dataclasses import asdict, dataclass
import hashlib
from importlib import resources
import json
from pathlib import Path
import re
from typing import Tuple

from linsba.json_input import read_json
from linsba.policies import DEFAULT_PROHIBITED_SERVICES


@dataclass(frozen=True)
class Policy:
    profile: str = "baseline"
    min_days: int = 1
    max_days: int = 90
    max_inactive_days: int = 30
    require_services: Tuple[str, ...] = ()
    prohibit_services: Tuple[str, ...] = ()

    def fingerprint(self, uid_min):
        fields = dict(asdict(self), version=1, uid_min=uid_min)
        return hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()


def service_list(values, field):
    if not isinstance(values, list) or len(values) > 32:
        raise ValueError(f"{field} must be an array of at most 32 service names")
    names = set()
    for value in values:
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_@:-]{0,126}", value):
            raise ValueError(f"{field} requires bare systemd service names without .service")
        if value in names:
            raise ValueError(f"duplicate service in {field}")
        names.add(value)
    return tuple(sorted(names))


def load_policy(path):
    data = read_json(path, 65536)
    if not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != 1:
        raise ValueError("policy requires integer version 1")
    data.pop("version")
    if data.keys() - asdict(Policy()).keys():
        raise ValueError("unknown policy field. See the documented version 1 schema")
    if data.get("profile", "baseline") not in ("baseline", "kernel", "extended"):
        raise ValueError("profile must be baseline, kernel or extended")
    for key in ("min_days", "max_days", "max_inactive_days"):
        if key in data and (type(data[key]) is not int or not 0 <= data[key] <= 99999):
            raise ValueError(f"{key} must be an integer from 0 to 99999")
    for field in ("require_services", "prohibit_services"):
        data[field] = service_list(data.get(field, []), field)
    policy = Policy(**data)
    if policy.max_days < 1 or policy.min_days > policy.max_days:
        raise ValueError("max_days must be positive and at least min_days")
    prohibited = set(DEFAULT_PROHIBITED_SERVICES) | set(policy.prohibit_services)
    required = {"sshd", "ssh", "auditd"} | set(policy.require_services)
    if required & prohibited:
        raise ValueError("a service cannot be both required and prohibited")
    return policy


def read_example_policy() -> str:
    """Return the canonical example policy JSON text without a trailing newline."""
    resource = resources.files("linsba").joinpath("data").joinpath("server-policy.json")
    if resource.is_file():
        text = resource.read_text(encoding="utf-8")
    else:
        # Editable installs and source checkouts read the single canonical file.
        checkout_file = Path(__file__).resolve().parents[1] / "examples" / "server-policy.json"
        if not (checkout_file.parents[1] / "pyproject.toml").is_file() or not checkout_file.is_file():
            raise FileNotFoundError("bundled example policy is unavailable")
        text = checkout_file.read_text(encoding="utf-8")
    normalized = text.replace("\r\n", "\n").rstrip("\n")
    json.loads(normalized)
    return normalized
