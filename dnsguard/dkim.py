"""Minimal DER reader and DKIM public key analysis using only the standard library."""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass

RSA_OID = bytes.fromhex("2a864886f70d010101")  # 1.2.840.113549.1.1.1 rsaEncryption
ED25519_OID = bytes.fromhex("2b6570")  # 1.3.101.112 id-Ed25519


class KeyParseError(ValueError):
    """Raised when a DKIM p= value is not a valid public key."""


@dataclass(frozen=True)
class KeyInfo:
    """What dnsguard could learn from one DKIM public key."""

    key_type: str  # "rsa", "ed25519" or "unknown"
    bits: int | None  # RSA modulus size in bits (256 for Ed25519)
    encoding: str  # "spki", "pkcs1" or "raw"


def _read_tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise KeyParseError("truncated DER: missing tag")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise KeyParseError("truncated DER: missing length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4:
            raise KeyParseError("unsupported DER length")
        if offset + count > len(data):
            raise KeyParseError("truncated DER: length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise KeyParseError("truncated DER: value")
    return tag, data[offset:end], end


def _parse_rsa_public_key(pkcs1: bytes) -> int:
    tag, seq, end = _read_tlv(pkcs1, 0)
    if tag != 0x30:
        raise KeyParseError("RSA key is not a SEQUENCE")
    if end != len(pkcs1):
        raise KeyParseError("trailing bytes after RSA key")
    t1, modulus, off = _read_tlv(seq, 0)
    t2, exponent, off2 = _read_tlv(seq, off)
    if t1 != 0x02 or t2 != 0x02:
        raise KeyParseError("RSA key fields must be INTEGER")
    if off2 != len(seq):
        raise KeyParseError("trailing bytes inside RSA key")
    if not modulus or not exponent:
        raise KeyParseError("RSA key field is empty")
    exp_value = int.from_bytes(exponent, "big")
    if exp_value < 3 or exp_value % 2 == 0:
        raise KeyParseError("RSA exponent is not a valid odd integer")
    mod_bytes = modulus.lstrip(b"\x00")
    bits = int.from_bytes(mod_bytes, "big").bit_length()
    if bits < 128:
        raise KeyParseError("RSA modulus is too small to be a valid key")
    return bits


def parse_public_key(der: bytes) -> KeyInfo:
    """Parse a DER SubjectPublicKeyInfo or PKCS#1 RSAPublicKey."""
    if not der:
        raise KeyParseError("empty key")
    tag, seq, end = _read_tlv(der, 0)
    if tag != 0x30:
        raise KeyParseError("key is not a DER SEQUENCE")
    if end != len(der):
        raise KeyParseError("trailing bytes after key")

    # Try SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING }.
    try:
        t1, alg, off = _read_tlv(seq, 0)
        if t1 == 0x30 and off < len(seq):
            t2, bitstr, off2 = _read_tlv(seq, off)
            if t2 == 0x03 and off2 == len(seq) and len(bitstr) >= 2 and bitstr[0] == 0:
                oid_tag, oid, _ = _read_tlv(alg, 0)
                if oid_tag == 0x06:
                    if oid == RSA_OID:
                        return KeyInfo("rsa", _parse_rsa_public_key(bitstr[1:]), "spki")
                    if oid == ED25519_OID:
                        if len(bitstr) - 1 != 32:
                            raise KeyParseError("Ed25519 key must be 32 bytes")
                        return KeyInfo("ed25519", 256, "spki")
                    return KeyInfo("unknown", None, "spki")
    except KeyParseError:
        raise

    # Try PKCS#1 RSAPublicKey: SEQUENCE { INTEGER modulus, INTEGER exponent }.
    t1, _, _ = _read_tlv(seq, 0)
    if t1 == 0x02:
        return KeyInfo("rsa", _parse_rsa_public_key(der), "pkcs1")
    raise KeyParseError("unrecognized public key structure")


def decode_dkim_key(p_value: str, key_type: str = "rsa") -> KeyInfo:
    """Decode a DKIM p= base64 value and return key information."""
    cleaned = "".join(p_value.split())
    if not cleaned:
        raise KeyParseError("p= value is empty")
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise KeyParseError(f"p= is not valid base64: {exc}") from None
    if not raw:
        raise KeyParseError("p= decoded to zero bytes")
    if key_type == "ed25519" and len(raw) == 32:
        return KeyInfo("ed25519", 256, "raw")
    return parse_public_key(raw)


def key_fingerprint(p_value: str) -> str:
    """Stable short fingerprint of a DKIM key (whitespace-insensitive)."""
    cleaned = "".join(p_value.split())
    return hashlib.sha256(cleaned.encode("ascii", "replace")).hexdigest()[:16]
