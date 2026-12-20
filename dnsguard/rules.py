"""Detection rule catalog and zone evaluation for dnsguard."""

from __future__ import annotations

import re
from typing import Any

from .dkim import KeyParseError, decode_dkim_key, key_fingerprint
from .models import Finding, Rule, Zone
from .spf import count_lookups, parse_spf

SPF_RE = re.compile(r"^v=spf1(?=\s|$)", re.I)
DMARC_RE = re.compile(r"^v=DMARC1(?=\s|;|$)", re.I)
DKIM_RE = re.compile(r"^v=DKIM1(?=\s|;|$)", re.I)

RULES: tuple[Rule, ...] = (
    Rule(
        "DNSG-001",
        "Missing SPF record",
        "high",
        "No TXT record starting with v=spf1 exists for the domain, so receivers cannot tell which hosts may send its mail.",
        "Publish one SPF TXT record that lists the authorized senders and ends with -all.",
        "7.5",
        ("email", "dns", "spf", "security"),
    ),
    Rule(
        "DNSG-002",
        "SPF allows all senders",
        "critical",
        "The SPF record uses +all (or bare all), which authorizes every host on the internet to send mail as this domain.",
        "Replace +all with -all and list the real senders with include, ip4 or ip6 mechanisms.",
        "9.5",
        ("email", "dns", "spf", "spoofing", "security"),
    ),
    Rule(
        "DNSG-003",
        "SPF uses softfail (~all)",
        "low",
        "The SPF record ends with ~all, which only marks unauthorized senders as softfail. Many receivers still deliver such mail.",
        "Move to -all once every legitimate sender is listed.",
        "3.0",
        ("email", "dns", "spf", "security"),
    ),
    Rule(
        "DNSG-004",
        "SPF has no enforcing all mechanism",
        "medium",
        "The SPF record has no all mechanism (and no redirect), or uses ?all. Unlisted senders get a neutral result, so SPF does not enforce anything.",
        "End the record with -all (or use redirect to a policy record that ends with -all).",
        "5.0",
        ("email", "dns", "spf", "security"),
    ),
    Rule(
        "DNSG-005",
        "SPF DNS lookup limit exceeded",
        "high",
        "The SPF record needs more than 10 DNS lookups (include, a, mx, ptr, exists, redirect), which makes receivers return PermError and lose SPF protection.",
        "Reduce include, a, mx, ptr, exists and redirect terms to 10 or fewer in total, including nested includes.",
        "7.0",
        ("email", "dns", "spf", "security"),
    ),
    Rule(
        "DNSG-006",
        "SPF contains an invalid mechanism",
        "medium",
        "One or more SPF terms are unknown, malformed, or carry an invalid value, domain or CIDR. Receivers treat the record as PermError.",
        "Fix or remove the listed terms and test the record with an SPF validator.",
        "5.5",
        ("email", "dns", "spf", "security"),
    ),
    Rule(
        "DNSG-007",
        "Multiple SPF records",
        "high",
        "More than one SPF TXT record exists for the domain. RFC 7208 allows only one, and receivers return PermError when they find several.",
        "Merge the authorized senders into a single SPF record and delete the others.",
        "8.0",
        ("email", "dns", "spf", "security"),
    ),
    Rule(
        "DNSG-008",
        "Missing DMARC record",
        "high",
        "No v=DMARC1 TXT record exists at _dmarc.<domain>, so receivers have no policy for mail that fails SPF and DKIM alignment.",
        "Publish a DMARC record at _dmarc.<domain> with at least p=quarantine (or p=reject) and a rua reporting address.",
        "7.5",
        ("email", "dns", "dmarc", "security"),
    ),
    Rule(
        "DNSG-009",
        "DMARC policy is p=none",
        "medium",
        "The DMARC record uses p=none, which only monitors mail and asks receivers to take no action on failures.",
        "Move to p=quarantine, then p=reject, after checking the aggregate reports.",
        "5.0",
        ("email", "dns", "dmarc", "security"),
    ),
    Rule(
        "DNSG-010",
        "DMARC pct below 100",
        "low",
        "The DMARC record sets pct below 100, so the policy is applied to only part of the failing mail.",
        "Raise pct to 100 once the policy is stable.",
        "3.0",
        ("email", "dns", "dmarc", "security"),
    ),
    Rule(
        "DNSG-011",
        "DMARC record has no rua address",
        "medium",
        "The DMARC record has no rua tag, so the domain owner gets no aggregate reports about failing mail.",
        "Add rua=mailto:<address> so receivers send aggregate reports.",
        "4.5",
        ("email", "dns", "dmarc", "monitoring", "security"),
    ),
    Rule(
        "DNSG-012",
        "No usable DKIM key records",
        "medium",
        "No <selector>._domainkey.<domain> TXT record with a usable public key was found, so DKIM signing cannot be verified.",
        "Publish a DKIM TXT record with v=DKIM1 and a 2048-bit RSA p= public key for each active selector.",
        "6.0",
        ("email", "dns", "dkim", "security"),
    ),
    Rule(
        "DNSG-013",
        "DKIM RSA key shorter than 1024 bits",
        "critical",
        "A DKIM RSA public key is shorter than 1024 bits, which is weak enough to be factored with modest resources.",
        "Rotate the selector and publish a 2048-bit RSA key.",
        "9.0",
        ("email", "dns", "dkim", "cryptography", "security"),
    ),
    Rule(
        "DNSG-014",
        "DKIM RSA key shorter than 2048 bits",
        "medium",
        "A DKIM RSA public key is 1024 to 2047 bits. It works today but is below the 2048-bit size recommended for new keys.",
        "Rotate the selector to a 2048-bit RSA key.",
        "5.0",
        ("email", "dns", "dkim", "cryptography", "security"),
    ),
    Rule(
        "DNSG-015",
        "DKIM key cannot be parsed",
        "medium",
        "A DKIM TXT record has a p= value that is not valid base64 or not a valid RSA or Ed25519 public key, so verifiers cannot use it.",
        "Regenerate the key pair and publish the correct base64 public key in p=.",
        "5.0",
        ("email", "dns", "dkim", "security"),
    ),
    Rule(
        "DNSG-016",
        "Same DKIM key reused across selectors",
        "low",
        "Two or more selectors publish the same public key. A key that is shared makes rotation and revocation harder.",
        "Use a separate key pair per selector or service, and retire old selectors.",
        "3.0",
        ("email", "dns", "dkim", "cryptography", "security"),
    ),
    Rule(
        "DNSG-017",
        "Missing MX record",
        "high",
        "The domain has no usable MX record, so senders cannot find a mail server for it.",
        "Publish MX records for the mail hosts, or a null MX record (0 .) if the domain neither sends nor receives mail.",
        "7.0",
        ("email", "dns", "mx", "security"),
    ),
    Rule(
        "DNSG-018",
        "MX target has no A or AAAA record in the zone",
        "medium",
        "An MX target inside this domain has no A or AAAA record in the zone file, so mail to it cannot be delivered. External MX targets are not checked offline.",
        "Add A or AAAA records for the listed MX hosts, or correct the MX target.",
        "5.0",
        ("email", "dns", "mx", "security"),
    ),
    Rule(
        "DNSG-019",
        "Null MX record (domain accepts no mail)",
        "low",
        "The domain publishes a null MX record (0 .), which tells senders it accepts no mail. This is valid only for domains that never receive mail.",
        "If the domain should receive mail, replace the null MX with a real mail host. If not, this is informational.",
        "2.0",
        ("email", "dns", "mx"),
    ),
    Rule(
        "DNSG-020",
        "Null MX mixed with real MX records",
        "medium",
        "The domain publishes both a null MX (0 .) and real MX records. RFC 7505 forbids this mix.",
        "Remove the null MX if the domain receives mail, or remove the real MX records if it does not.",
        "5.0",
        ("email", "dns", "mx", "security"),
    ),
    Rule(
        "DNSG-021",
        "Missing CAA record",
        "low",
        "The domain has no CAA record, so any certificate authority may issue certificates for it.",
        "Publish CAA records that list the CAs allowed to issue certificates for the domain.",
        "2.5",
        ("dns", "caa", "tls", "security"),
    ),
    Rule(
        "DNSG-022",
        "CAA issue ';' record present",
        "low",
        "A CAA record with issue \";\" forbids every CA from issuing certificates, unless another issue record allows one.",
        "Confirm this is intentional. Otherwise remove the ';' record or add an issue record for your CA.",
        "2.5",
        ("dns", "caa", "tls", "security"),
    ),
)

RULES_BY_ID = {rule.id: rule for rule in RULES}


def _finding(rule_id: str, detail: str, evidence: dict[str, Any]) -> Finding:
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        title=rule.title,
        detail=detail,
        remediation=rule.remediation,
        evidence=evidence,
    )


def _parse_tags(value: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in value.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        key, _, val = part.partition("=")
        key = key.strip().lower()
        if key and key not in tags:
            tags[key] = val.strip()
    return tags


def _spf_by_domain(zone: Zone) -> dict[str, list[str]]:
    mapping: dict[str, list[str]] = {}
    for record in zone.of_type("TXT"):
        if SPF_RE.match(record.value):
            mapping.setdefault(record.name, []).append(record.value)
    return mapping


def _evaluate_spf(zone: Zone, findings: list[Finding]) -> None:
    domain = zone.domain
    spf_records = [r.value for r in zone.txt(domain) if SPF_RE.match(r.value)]
    if not spf_records:
        findings.append(
            _finding("DNSG-001", f"No SPF record was found for {domain}.", {"domain": domain})
        )
        return
    if len(spf_records) > 1:
        findings.append(
            _finding(
                "DNSG-007",
                f"{len(spf_records)} SPF records exist for {domain}; RFC 7208 allows only one.",
                {"count": len(spf_records), "records": spf_records},
            )
        )
    parsed = parse_spf(spf_records[0])
    if parsed.all_qualifier == "+":
        findings.append(
            _finding(
                "DNSG-002",
                f"The SPF record for {domain} ends with all (or +all), which permits any sender.",
                {"record": spf_records[0], "all_qualifier": "+"},
            )
        )
    elif parsed.all_qualifier == "~":
        findings.append(
            _finding(
                "DNSG-003",
                f"The SPF record for {domain} uses ~all (softfail) instead of -all.",
                {"record": spf_records[0], "all_qualifier": "~"},
            )
        )
    elif parsed.all_qualifier == "?":
        findings.append(
            _finding(
                "DNSG-004",
                f"The SPF record for {domain} uses ?all, which gives a neutral result for every sender.",
                {"record": spf_records[0], "all_qualifier": "?"},
            )
        )
    elif parsed.all_qualifier is None and parsed.redirect is None:
        findings.append(
            _finding(
                "DNSG-004",
                f"The SPF record for {domain} has no all mechanism and no redirect modifier.",
                {"record": spf_records[0]},
            )
        )

    invalid = [term for term in parsed.terms if not term.valid]
    if invalid:
        findings.append(
            _finding(
                "DNSG-006",
                f"The SPF record for {domain} has {len(invalid)} invalid term(s).",
                {
                    "record": spf_records[0],
                    "terms": [{"term": term.raw, "reason": term.reason} for term in invalid],
                },
            )
        )

    report = count_lookups(parsed, domain, _spf_by_domain(zone))
    if report.overflow:
        findings.append(
            _finding(
                "DNSG-005",
                f"The SPF record for {domain} needs more than 10 DNS lookups (counted {report.total}).",
                {"count": report.total, "chain": list(report.chain)},
            )
        )


def _evaluate_dmarc(zone: Zone, findings: list[Finding]) -> None:
    domain = zone.domain
    dmarc_name = f"_dmarc.{domain}"
    dmarc_records = [r.value for r in zone.txt(dmarc_name) if DMARC_RE.match(r.value)]
    if not dmarc_records:
        findings.append(
            _finding(
                "DNSG-008",
                f"No DMARC record was found at {dmarc_name}.",
                {"name": dmarc_name},
            )
        )
        return
    record = dmarc_records[0]
    tags = _parse_tags(record)
    policy = tags.get("p", "").strip().lower()
    if policy == "none":
        findings.append(
            _finding(
                "DNSG-009",
                f"The DMARC record for {domain} uses p=none (monitor only).",
                {"record": record, "p": "none"},
            )
        )
    if "pct" in tags:
        raw_pct = tags["pct"].strip()
        try:
            pct = int(raw_pct)
        except ValueError:
            pct = None
        if pct is None:
            findings.append(
                _finding(
                    "DNSG-010",
                    f"The DMARC record for {domain} has a non-integer pct value: {raw_pct!r}.",
                    {"record": record, "pct": raw_pct},
                )
            )
        elif 0 <= pct < 100:
            findings.append(
                _finding(
                    "DNSG-010",
                    f"The DMARC record for {domain} sets pct={pct}, so the policy covers only part of failing mail.",
                    {"record": record, "pct": pct},
                )
            )
    if not tags.get("rua", "").strip():
        findings.append(
            _finding(
                "DNSG-011",
                f"The DMARC record for {domain} has no rua reporting address.",
                {"record": record},
            )
        )


def _evaluate_dkim(zone: Zone, findings: list[Finding]) -> None:
    domain = zone.domain
    suffix = f"._domainkey.{domain}"
    selectors: dict[str, list[str]] = {}
    for record in zone.of_type("TXT"):
        if record.name.endswith(suffix):
            selector = record.name[: -len(suffix)]
            if selector:
                selectors.setdefault(selector, []).append(record.value)
    if not selectors:
        findings.append(
            _finding(
                "DNSG-012",
                f"No <selector>._domainkey.{domain} TXT record was found.",
                {"domain": domain, "selectors": []},
            )
        )
        return

    usable = 0
    short_1024: list[dict[str, Any]] = []
    short_2048: list[dict[str, Any]] = []
    invalid: list[dict[str, Any]] = []
    fingerprints: dict[str, list[str]] = {}
    revoked: list[str] = []

    for selector in sorted(selectors):
        values = selectors[selector]
        value = next(
            (v for v in values if DKIM_RE.match(v) or "p=" in v.lower()),
            values[0],
        )
        tags = _parse_tags(value)
        key_type = tags.get("k", "rsa").strip().lower() or "rsa"
        p_value = tags.get("p", "").strip()
        if "p" not in tags:
            invalid.append({"selector": selector, "reason": "DKIM record has no p= tag"})
            continue
        if not p_value:
            revoked.append(selector)
            continue
        try:
            info = decode_dkim_key(p_value, key_type)
        except KeyParseError as exc:
            invalid.append({"selector": selector, "reason": str(exc)})
            continue
        if info.key_type == "rsa" and info.bits is not None:
            usable += 1
            if info.bits < 1024:
                short_1024.append({"selector": selector, "bits": info.bits})
            elif info.bits < 2048:
                short_2048.append({"selector": selector, "bits": info.bits})
        elif info.key_type == "ed25519":
            usable += 1
        else:
            invalid.append({"selector": selector, "reason": "unsupported public key algorithm"})
            continue
        fingerprints.setdefault(key_fingerprint(p_value), []).append(selector)

    if usable == 0:
        detail = f"No usable DKIM key was found for {domain}."
        if revoked:
            detail += " Selectors with an empty p= (revoked key): " + ", ".join(revoked) + "."
        findings.append(
            _finding(
                "DNSG-012",
                detail,
                {"domain": domain, "selectors": sorted(selectors), "revoked": revoked},
            )
        )
    if short_1024:
        listed = ", ".join(f"{item['selector']} ({item['bits']} bits)" for item in short_1024)
        findings.append(
            _finding(
                "DNSG-013",
                f"DKIM RSA key is shorter than 1024 bits: {listed}.",
                {"keys": short_1024},
            )
        )
    if short_2048:
        listed = ", ".join(f"{item['selector']} ({item['bits']} bits)" for item in short_2048)
        findings.append(
            _finding(
                "DNSG-014",
                f"DKIM RSA key is shorter than 2048 bits: {listed}.",
                {"keys": short_2048},
            )
        )
    if invalid:
        findings.append(
            _finding(
                "DNSG-015",
                f"{len(invalid)} DKIM record(s) for {domain} have a key that cannot be parsed.",
                {"keys": invalid},
            )
        )
    reused = {fp: names for fp, names in fingerprints.items() if len(names) > 1}
    if reused:
        items = [
            {"fingerprint": fp, "selectors": sorted(names)} for fp, names in sorted(reused.items())
        ]
        names_text = "; ".join(", ".join(sorted(names)) for names in reused.values())
        findings.append(
            _finding(
                "DNSG-016",
                f"The same DKIM public key is reused across selectors: {names_text}.",
                {"keys": items},
            )
        )


def _evaluate_mx(zone: Zone, findings: list[Finding]) -> None:
    domain = zone.domain
    mx_records = zone.of_type("MX", domain)
    mxs: list[tuple[int, str]] = []
    null_mx = False
    for record in mx_records:
        parts = record.value.split()
        if len(parts) != 2:
            continue
        try:
            preference = int(parts[0])
        except ValueError:
            continue
        if not 0 <= preference <= 65535:
            continue
        host = parts[1].strip().lower().rstrip(".")
        if host in ("", "."):
            null_mx = True
        else:
            mxs.append((preference, host))

    if not mx_records or (not null_mx and not mxs):
        findings.append(
            _finding(
                "DNSG-017",
                f"No usable MX record was found for {domain}.",
                {"domain": domain},
            )
        )
    elif null_mx and mxs:
        findings.append(
            _finding(
                "DNSG-020",
                f"The MX set for {domain} mixes a null MX (0 .) with real MX records.",
                {"hosts": sorted({host for _, host in mxs})},
            )
        )
    elif null_mx and not mxs:
        findings.append(
            _finding(
                "DNSG-019",
                f"{domain} publishes a null MX record (0 .) and accepts no mail.",
                {"record": "0 ."},
            )
        )

    if mxs:
        owned = {record.name for record in zone.records if record.type in ("A", "AAAA")}
        missing: list[str] = []
        for _, host in mxs:
            if host == domain or host.endswith("." + domain):
                if host not in owned and host not in missing:
                    missing.append(host)
        if missing:
            findings.append(
                _finding(
                    "DNSG-018",
                    f"MX target(s) inside {domain} have no A or AAAA record in the zone: {', '.join(sorted(missing))}.",
                    {"targets": sorted(missing)},
                )
            )


def _evaluate_caa(zone: Zone, findings: list[Finding]) -> None:
    domain = zone.domain
    records = zone.of_type("CAA", domain)
    if not records:
        findings.append(
            _finding(
                "DNSG-021",
                f"No CAA record was found for {domain}.",
                {"domain": domain},
            )
        )
        return
    blocking: list[str] = []
    for record in records:
        parts = record.value.split(None, 2)
        if len(parts) < 3:
            continue
        tag = parts[1].strip().lower()
        value = parts[2].strip().strip('"').strip().rstrip(".").strip()
        if tag == "issue" and value == ";":
            blocking.append(record.value)
    if blocking:
        findings.append(
            _finding(
                "DNSG-022",
                f"{domain} has a CAA issue ';' record that forbids every CA from issuing certificates.",
                {"records": blocking},
            )
        )


def evaluate(zone: Zone) -> list[Finding]:
    """Run every rule family on a parsed zone and return the findings."""
    findings: list[Finding] = []
    _evaluate_spf(zone, findings)
    _evaluate_dmarc(zone, findings)
    _evaluate_dkim(zone, findings)
    _evaluate_mx(zone, findings)
    _evaluate_caa(zone, findings)
    return findings
