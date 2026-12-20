"""Data models shared by the dnsguard modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEVERITY_WEIGHT = {"critical": 25, "high": 12, "medium": 6, "low": 2}
GRADE_BANDS = ((90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F"))


class ZoneError(Exception):
    """Raised when a zone file cannot be read, parsed or understood."""


@dataclass(frozen=True)
class Rule:
    """Metadata for one detection rule."""

    id: str
    title: str
    severity: str
    description: str
    remediation: str
    security_severity: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class ZoneRecord:
    """One normalized DNS record from the input file."""

    index: int
    type: str
    name: str
    value: str


@dataclass(frozen=True)
class Zone:
    """A domain and its records, normalized for lookups."""

    domain: str
    records: tuple[ZoneRecord, ...]

    def of_type(self, rtype: str, name: str | None = None) -> tuple[ZoneRecord, ...]:
        rtype = rtype.upper()
        return tuple(
            record
            for record in self.records
            if record.type == rtype and (name is None or record.name == name)
        )

    def txt(self, name: str) -> tuple[ZoneRecord, ...]:
        return self.of_type("TXT", name)


@dataclass(frozen=True)
class Finding:
    """One rule hit on one zone."""

    rule_id: str
    severity: str
    title: str
    detail: str
    remediation: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class AuditResult:
    """Result of auditing one zone: findings plus computed posture score/grade."""

    domain: str
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {"total": len(self.findings)}
        for severity in SEVERITIES:
            counts[severity] = sum(1 for f in self.findings if f.severity == severity)
        return counts

    def penalty(self) -> int:
        return sum(SEVERITY_WEIGHT[f.severity] for f in self.findings)

    def score(self) -> int:
        return max(0, 100 - self.penalty())

    def grade(self) -> str:
        score = self.score()
        for floor, letter in GRADE_BANDS:
            if score >= floor:
                return letter
        return "F"  # pragma: no cover - GRADE_BANDS ends at 0
