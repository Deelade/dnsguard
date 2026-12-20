# dnsguard

Offline email and DNS security posture auditor. dnsguard reads a JSON snapshot of a domain's DNS records, checks SPF, DMARC, DKIM, MX and CAA with 22 rules, and reports findings plus a posture score and letter grade as text or JSON. Written in Python 3.10+ with zero external dependencies and no network access.

## Why

SPF, DMARC, DKIM, MX and CAA are the parts of a domain an attacker checks first for spoofing and phishing. A missing `-all`, a `p=none` policy or a 512-bit DKIM key is easy to miss in a zone file. dnsguard is a fast offline check for a terminal or CI job: export the records you care about, audit them, and see exactly which rule fired and how to fix it.

## How it works

1. **Parse** the zone JSON: `domain` plus a `records` list of `{type, name, value}` objects. Names are lowercased and trailing dots are removed. TXT records at the domain are checked for SPF, TXT at `_dmarc.<domain>` for DMARC, and TXT at `<selector>._domainkey.<domain>` for DKIM. MX, A, AAAA and CAA records are read for the matching checks.
2. **SPF**: parse terms with qualifiers and both mechanisms and modifiers; count DNS lookups (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`) per RFC 7208 section 4.6.4, resolving nested `include` and `redirect` targets that exist in the same file, with loop protection and a depth limit of 6.
3. **DKIM**: decode the `p=` base64 value and parse the DER SubjectPublicKeyInfo or PKCS#1 RSAPublicKey with a small built-in DER reader to get the real RSA modulus size. Ed25519 keys are accepted. Key reuse across selectors is detected by fingerprint.
4. **Report** findings sorted by severity (critical, high, medium, low) and rule ID, with evidence, a concrete fix, a score from 0 to 100 and a letter grade.

## Requirements

Python 3.10 or newer. No third-party packages.

## Usage

Run from the repository root:

```
python -m dnsguard audit ZONE.json [--format text|json] [--min-severity critical|high|medium|low] [-o FILE]
python -m dnsguard rules
python -m dnsguard --version
```

`ZONE.json` is one zone file. `--min-severity` defaults to `medium`. Use `-o report.json` to write the report to a file instead of stdout.

### Example: a clean zone

```
$ python -m dnsguard audit examples/strong.json
dnsguard 1.0.0: audited example.com: score 100/100 (grade A), 0 findings (critical 0, high 0, medium 0, low 0)

No findings.
```

That run exits with code `0`.

### Example: a weak zone

```
$ python -m dnsguard audit examples/weak-dkim.json
dnsguard 1.0.0: audited weak.test: score 49/100 (grade F), 8 findings (critical 1, high 0, medium 3, low 4)

[CRITICAL] DNSG-013 DKIM RSA key shorter than 1024 bits
  DKIM RSA key is shorter than 1024 bits: s1 (512 bits), s2 (512 bits).
  Evidence: keys=[{"selector": "s1", "bits": 512}, {"selector": "s2", "bits": 512}]
  Fix: Rotate the selector and publish a 2048-bit RSA key.

[MEDIUM] DNSG-009 DMARC policy is p=none
  The DMARC record for weak.test uses p=none (monitor only).
  Evidence: record=v=DMARC1; p=none; pct=50; p=none
  Fix: Move to p=quarantine, then p=reject, after checking the aggregate reports.
...
```

That run exits with code `1`. The full output lists all 8 findings: `DNSG-003`, `DNSG-009`, `DNSG-010`, `DNSG-011`, `DNSG-013`, `DNSG-016`, `DNSG-018` and `DNSG-021`.

### Example: SPF lookup overflow

```
$ python -m dnsguard audit examples/lookups.json
dnsguard 1.0.0: audited lookup.test: score 88/100 (grade B), 1 finding (critical 0, high 1, medium 0, low 0)

[HIGH] DNSG-005 SPF DNS lookup limit exceeded
  The SPF record for lookup.test needs more than 10 DNS lookups (counted 11).
  Evidence: count=11; chain=["include:a.lookup.test", "include:b.lookup.test", "include:c.lookup.test", "include:d.lookup.test", "include:e.lookup.test", "include:f.lookup.test", "include:g.lookup.test", "include:h.lookup.test", "include:i.lookup.test", "include:j.lookup.test", "include:k.lookup.test"]
  Fix: Reduce include, a, mx, ptr, exists and redirect terms to 10 or fewer in total, including nested includes.
```

### JSON output

```
$ python -m dnsguard audit examples/strong.json --format json
{
  "tool": "dnsguard",
  "version": "1.0.0",
  "domain": "example.com",
  "score": 100,
  "grade": "A",
  "summary": {
    "total": 0,
    "critical": 0,
    "high": 0,
    "medium": 0,
    "low": 0
  },
  "findings": []
}
```

With findings, each entry in `findings` has `rule_id`, `severity`, `title`, `detail`, `remediation` and `evidence`.

### Bundled examples

| File | What it contains | Result |
| --- | --- | --- |
| `examples/strong.json` | SPF with nested include and `-all`, DMARC `p=reject` with `rua` and `pct=100`, 2048-bit DKIM key, MX with A record, CAA | 0 findings, score 100, grade A |
| `examples/missing.json` | MX and A record only: no SPF, DMARC, DKIM or CAA | 4 findings (2 high, 1 medium, 1 low), score 68, grade D |
| `examples/lookups.json` | SPF with 11 `include` terms | 1 finding (1 high), score 88, grade B |
| `examples/weak-dkim.json` | SPF `~all`, DMARC `p=none; pct=50` without `rua`, one 512-bit key reused on two selectors, MX without A, no CAA | 8 findings (1 critical, 3 medium, 4 low), score 49, grade F |

### Scoring and grades

The score starts at 100 and subtracts a fixed weight per finding: critical 25, high 12, medium 6, low 2. The score is clamped at 0. Grades: A 90-100, B 80-89, C 70-79, D 60-69, F 0-59. There is at most one finding per rule per zone.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Audit completed, no finding at or above `--min-severity` (default `medium`) |
| `1` | Audit completed and at least one finding is at or above `--min-severity` |
| `2` | Usage, I/O or parse error (missing file, invalid JSON, bad zone schema, bad CLI option) |

## Rules

| ID | Severity | Detects |
| --- | --- | --- |
| DNSG-001 | high | No SPF TXT record at the domain |
| DNSG-002 | critical | SPF `+all` or bare `all` (any sender authorized) |
| DNSG-003 | low | SPF ends in `~all` (softfail) |
| DNSG-004 | medium | SPF has no `all` and no `redirect`, or uses `?all` |
| DNSG-005 | high | SPF needs more than 10 DNS lookups, including nested includes found in the file |
| DNSG-006 | medium | SPF term is unknown, malformed, or has an invalid domain, address or CIDR |
| DNSG-007 | high | More than one SPF record for the domain |
| DNSG-008 | high | No DMARC TXT record at `_dmarc.<domain>` |
| DNSG-009 | medium | DMARC `p=none` |
| DNSG-010 | low | DMARC `pct` below 100 (or not an integer) |
| DNSG-011 | medium | DMARC record without `rua` |
| DNSG-012 | medium | No usable DKIM key record (missing, empty `p=`, or no valid key) |
| DNSG-013 | critical | DKIM RSA key shorter than 1024 bits |
| DNSG-014 | medium | DKIM RSA key of 1024 to 2047 bits |
| DNSG-015 | medium | DKIM `p=` is invalid base64, not a valid public key, or the `p` tag is missing |
| DNSG-016 | low | Same DKIM public key reused across selectors |
| DNSG-017 | high | No usable MX record |
| DNSG-018 | medium | MX target inside the domain has no A or AAAA record in the zone |
| DNSG-019 | low | Null MX record (`0 .`): domain accepts no mail |
| DNSG-020 | medium | Null MX mixed with real MX records |
| DNSG-021 | low | No CAA record at the domain |
| DNSG-022 | low | CAA `issue ";"` record present |

Every finding carries the rule ID, severity, title, detail, evidence and a concrete fix.

## Project layout

```
dnsguard/
  __init__.py    version
  __main__.py    python -m dnsguard entry point
  models.py      Rule, ZoneRecord, Zone, Finding, AuditResult, scoring weights
  spf.py         SPF term parser and DNS lookup counter
  dkim.py        minimal DER reader and DKIM key checks
  rules.py       rule catalog and zone evaluation
  engine.py      zone JSON parsing, validation and audit orchestration
  formats.py     text and JSON renderers
  cli.py         argparse CLI and exit codes
tests/           unittest suite (311 tests)
examples/        four sample zone snapshots
```

## Tests

```
python -m unittest discover -s tests -v
```

The suite has 311 tests and covers the DER reader (valid RSA SPKI and PKCS#1 keys, Ed25519, malformed inputs), SPF term parsing and lookup counting (nested includes, redirects, loops, depth limit, overflow), zone validation and errors, every rule with positive and negative cases, the scoring and grade bands, both output formats, and CLI flags, exit codes and error paths. CI runs the same tests and demo commands on Python 3.10, 3.11 and 3.12.

## Limitations

- Offline only: it reads the JSON snapshot and never queries DNS. SPF `include` or `redirect` targets that are not present in the file count as one lookup each and are not checked further.
- SPF macros (`%{d}`, `%{i}`, and others) and the `ptr` target lookup are not expanded; values containing macros are reported as invalid.
- A single CIDR on `a` or `mx` is validated as an IPv4 prefix (0-32); the dual form `ip4/ip6` accepts 0-32 and 0-128.
- DKIM supports RSA (SubjectPublicKeyInfo or PKCS#1 RSAPublicKey) and Ed25519 (raw 32-byte or SPKI). Other key types are flagged as unsupported. It does not verify signatures or compare the `i=` domain.
- External MX targets are not checked for A or AAAA records, because the file only describes one zone.
- Only the first DMARC record is evaluated, and DMARC alignment or aggregate report contents are out of scope.
- CAA records must be one string per record in the form `flags tag value`; the parser does not expand CNAME chains.
- The input schema is a flat record list: there is no DNS resolution and no automatic following of CNAMEs.

## License

MIT. See [LICENSE](LICENSE).
