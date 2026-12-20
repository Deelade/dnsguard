"""Shared helpers for the dnsguard test suite."""

from __future__ import annotations

import base64
import contextlib
import io
import json
from pathlib import Path

from dnsguard.cli import main
from dnsguard.engine import audit_zone, parse_zone

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"

# Test RSA public keys generated once with OpenSSL; public values only.
SPKI512 = (
    "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAKXEmIqU7lD12IxefAX5skNd5z84OLtd24/"
    "Xw0Yb96gaXB/DSSi4VMXDo/gskMRh3xCB71pssCnphY2fcChccPMCAwEAAQ=="
)
SPKI1024 = (
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCuSaPDx42/WoPQxFIaB01sUFGaPSWi"
    "WapTh02sHccnmSyKC0L6ZB/ftd1PORWW6cP4UNGM2o6JGtTpijTsKCZynFZXaowoBEhu1"
    "+pW2uJbcz6gPBcGl5IifjVsr7utVLU9F13LuM3sTDVxe1BSGm0E1y4cU55Al3UlOe7BXwA"
    "q2QIDAQAB"
)
PKCS1_1024 = (
    "MIGJAoGBAK5Jo8PHjb9ag9DEUhoHTWxQUZo9JaJZqlOHTawdxyeZLIoLQvpkH9+13U85"
    "FZbpw/hQ0Yzajoka1OmKNOwoJnKcVldqjCgESG7X6lba4ltzPqA8FwaXkiJ+NWyvu61UtT"
    "0XXcu4zexMNXF7UFIabQTXLhxTnkCXdSU57sFfACrZAgMBAAE="
)
SPKI2048 = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvzMKycNIw7RGtThREmcNeCroM"
    "LBYQUmjpCtbPZVYZeyiPJL6JSJ7XCDFMKhVvSZ/PQX8z2mhv/tECUaquB/lQsf3RAyml0h"
    "EsSDfv0QxeFhj/2B5/dXm84Hv9FN8bMJM02tjtmME7VnRjmdwK8Hw5RGHiLgQnrW+Xz8K3"
    "/Rg0acT24LKXREVRmkp9Zw5v/xZYvTpiRQO124Fji/7UtQatuuhpQ/c0vW4LXjSVWptVH"
    "I4NDn75sTLf/qRv44ewh4nooQTsGoEv+uW8BSj/xD+7pr4LNOGHrIMA9XuUW93WpUrUODj"
    "pIsuyJi6CI1jKdDSvF8/nbWFLvfLiXU6k6CAGwIDAQAB"
)


def _tlv(tag: int, value: bytes) -> bytes:
    length = len(value)
    if length < 0x80:
        header = bytes([tag, length])
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
        header = bytes([tag, 0x80 | len(raw)]) + raw
    return header + value


def spki_to_pkcs1(spki_b64: str) -> str:
    """Strip the SubjectPublicKeyInfo wrapper from a base64 SPKI key."""
    der = base64.b64decode(spki_b64)
    # Outer SEQUENCE -> AlgorithmIdentifier, BIT STRING; return RSAPublicKey bytes.
    offset = 2 if der[1] < 0x80 else 2 + (der[1] & 0x7F)
    # AlgorithmIdentifier is a short SEQUENCE (15 bytes for rsaEncryption + NULL).
    alg_end = offset + 2 + der[offset + 1]
    bit_tag = der[alg_end]
    bit_len = der[alg_end + 1]
    bit_value = der[alg_end + 2 : alg_end + 2 + bit_len]
    assert bit_tag == 0x03 and bit_value[0] == 0
    return base64.b64encode(bit_value[1:]).decode("ascii")


PKCS1_512 = spki_to_pkcs1(SPKI512)


def rec(rtype: str, name: str, value: str) -> dict:
    return {"type": rtype, "name": name, "value": value}


def zone_data(domain: str, records: list[dict]) -> dict:
    return {"domain": domain, "records": list(records)}


def audit(domain: str, records: list[dict]):
    return audit_zone(parse_zone(zone_data(domain, records)))


def rule_ids(result) -> list[str]:
    return [finding.rule_id for finding in result.findings]


def base_records(domain: str = "example.test") -> list[dict]:
    """A fully compliant zone; tests mutate one record at a time."""
    return [
        rec("TXT", domain, f"v=spf1 include:_spf.{domain} -all"),
        rec("TXT", f"_spf.{domain}", "v=spf1 ip4:203.0.113.0/24 -all"),
        rec("TXT", f"_dmarc.{domain}", f"v=DMARC1; p=reject; rua=mailto:dmarc@{domain}"),
        rec("TXT", f"s1._domainkey.{domain}", "v=DKIM1; k=rsa; p=" + SPKI2048),
        rec("MX", domain, f"10 mail.{domain}"),
        rec("A", f"mail.{domain}", "203.0.113.10"),
        rec("CAA", domain, '0 issue "letsencrypt.org"'),
    ]


def drop(records: list[dict], rtype: str | None = None, name: str | None = None, contains: str | None = None) -> list[dict]:
    """Return records without entries that match every given filter."""
    out: list[dict] = []
    for record in records:
        if rtype is not None and record["type"] != rtype:
            out.append(record)
            continue
        if name is not None and record["name"].lower() != name.lower():
            out.append(record)
            continue
        if contains is not None and contains.lower() not in record["value"].lower():
            out.append(record)
            continue
        # every given filter matched, so drop this record
    return out


def add(records: list[dict], rtype: str, name: str, value: str) -> list[dict]:
    return list(records) + [rec(rtype, name, value)]


def replace(records: list[dict], rtype: str, name: str, value: str, contains: str | None = None) -> list[dict]:
    return add(drop(records, rtype, name, contains), rtype, name, value)


def base_zone(mutate=None, domain: str = "example.test"):
    records = base_records(domain)
    if mutate is not None:
        records = mutate(records)
    return audit(domain, records)


def run_cli(argv: list[str]):
    """Run the CLI in-process and return (exit_code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 2
    return code, out.getvalue(), err.getvalue()


def write_text(tmpdir: str, name: str, text: str) -> str:
    path = Path(tmpdir) / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def write_zone(tmpdir: str, data: dict, name: str = "zone.json") -> str:
    return write_text(tmpdir, name, json.dumps(data))
