"""Zone loading, validation and audit orchestration."""

from __future__ import annotations

import json
from pathlib import Path

from .models import AuditResult, SEVERITY_RANK, Zone, ZoneError, ZoneRecord


def _norm_name(name: str) -> str:
    return name.strip().lower().rstrip(".")


def parse_zone(data: object) -> Zone:
    """Validate a decoded JSON object and build a normalized Zone."""
    if not isinstance(data, dict):
        raise ZoneError("zone must be a JSON object")
    domain = data.get("domain")
    if not isinstance(domain, str) or not domain.strip():
        raise ZoneError("missing or invalid 'domain' (expected a non-empty string)")
    domain = _norm_name(domain)
    if not domain or any(ch.isspace() for ch in domain):
        raise ZoneError("invalid 'domain'")
    raw_records = data.get("records")
    if not isinstance(raw_records, list):
        raise ZoneError("missing or invalid 'records' (expected a list)")
    records: list[ZoneRecord] = []
    for index, item in enumerate(raw_records):
        if not isinstance(item, dict):
            raise ZoneError(f"record {index}: must be an object")
        for key in ("type", "name", "value"):
            if key not in item:
                raise ZoneError(f"record {index}: missing '{key}'")
            if not isinstance(item[key], str):
                raise ZoneError(f"record {index}: '{key}' must be a string")
        rtype = item["type"].strip().upper()
        name = _norm_name(item["name"])
        if not rtype:
            raise ZoneError(f"record {index}: empty 'type'")
        if not name:
            raise ZoneError(f"record {index}: empty 'name'")
        records.append(
            ZoneRecord(index=index, type=rtype, name=name, value=item["value"].strip())
        )
    return Zone(domain=domain, records=tuple(records))


def load_zone(path: str | Path) -> Zone:
    """Read and parse one zone JSON file."""
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise ZoneError(f"cannot read {path}: {exc.strerror or exc}") from None
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ZoneError(f"invalid JSON in {path}: {exc.msg} (line {exc.lineno})") from None
    return parse_zone(data)


def audit_zone(zone: Zone) -> AuditResult:
    """Evaluate all rules on a zone and sort findings by severity, then rule ID."""
    from .rules import evaluate

    findings = evaluate(zone)
    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id))
    return AuditResult(domain=zone.domain, findings=tuple(findings))


def audit_path(path: str | Path) -> AuditResult:
    """Load a zone file and audit it."""
    return audit_zone(load_zone(path))
