"""Core data models for findings and audit results."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional


class FindingStatus(str, Enum):
    """Possible outcomes for an audited control."""
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"
    ERROR = "ERROR"


class PasswordStatus(str, Enum):
    """Sanitized representation of an account's password field in /etc/shadow."""
    LOCKED = "LOCKED"
    DISABLED = "DISABLED"
    UNLOCKED = "UNLOCKED"
    EMPTY = "EMPTY"


@dataclass
class Finding:
    """Represents the evaluated result of a security control."""
    control_id: str
    title: str
    status: FindingStatus
    expected: str
    observed: str
    evidence: str
    remediation: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)

    policy_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Serialize finding to a JSON-compatible dictionary."""
        result = {
            "control_id": self.control_id,
            "title": self.title,
            "status": self.status.value,
            "expected": self.expected,
            "observed": self.observed,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "details": self.details,
        }

        if self.policy_id:
            result["policy_id"] = self.policy_id
        return result

    def to_human_readable(self) -> str:
        """Format finding for terminal output."""
        output = (
            f"[{self.status.value}] {self.control_id} - {self.title}\n"
            f"Expected: {self.expected}\n"
            f"Observed: {self.observed}\n"
            f"Evidence: {self.evidence}"
        )
        if self.remediation:
            output += f"\nRemediation: {self.remediation}"
        return output
