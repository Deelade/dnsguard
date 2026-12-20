"""Tests for the DER reader and DKIM public key analysis."""

import base64
import unittest

from dnsguard.dkim import KeyParseError, decode_dkim_key, key_fingerprint, parse_public_key
from support import PKCS1_1024, PKCS1_512, SPKI1024, SPKI2048, SPKI512, _tlv


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def rsa_pkcs1(modulus: bytes, exponent: bytes) -> bytes:
    return _tlv(0x30, _tlv(0x02, modulus) + _tlv(0x02, exponent))


def spki_with_oid(oid: bytes, key_bytes: bytes) -> bytes:
    alg = _tlv(0x30, _tlv(0x06, oid))
    return _tlv(0x30, alg + _tlv(0x03, b"\x00" + key_bytes))


def ed25519_spki(key: bytes) -> bytes:
    return spki_with_oid(bytes.fromhex("2b6570"), key)


class ValidKeyTests(unittest.TestCase):
    def test_spki_512(self):
        info = decode_dkim_key(SPKI512)
        self.assertEqual(info.key_type, "rsa")
        self.assertEqual(info.bits, 512)
        self.assertEqual(info.encoding, "spki")

    def test_spki_1024(self):
        info = decode_dkim_key(SPKI1024)
        self.assertEqual((info.key_type, info.bits, info.encoding), ("rsa", 1024, "spki"))

    def test_spki_2048(self):
        info = decode_dkim_key(SPKI2048)
        self.assertEqual((info.key_type, info.bits, info.encoding), ("rsa", 2048, "spki"))

    def test_pkcs1_1024(self):
        info = decode_dkim_key(PKCS1_1024)
        self.assertEqual((info.key_type, info.bits, info.encoding), ("rsa", 1024, "pkcs1"))

    def test_pkcs1_512(self):
        info = decode_dkim_key(PKCS1_512)
        self.assertEqual((info.key_type, info.bits, info.encoding), ("rsa", 512, "pkcs1"))

    def test_decode_ignores_whitespace(self):
        spaced = " \n".join([SPKI1024[:40], SPKI1024[40:80], SPKI1024[80:], ""])
        info = decode_dkim_key(spaced)
        self.assertEqual(info.bits, 1024)

    def test_parse_public_key_direct(self):
        info = parse_public_key(base64.b64decode(SPKI2048))
        self.assertEqual(info.bits, 2048)

    def test_ed25519_raw_key(self):
        info = decode_dkim_key(b64(b"\x07" * 32), "ed25519")
        self.assertEqual((info.key_type, info.bits, info.encoding), ("ed25519", 256, "raw"))

    def test_ed25519_spki_key(self):
        info = decode_dkim_key(b64(ed25519_spki(b"\x09" * 32)))
        self.assertEqual((info.key_type, info.bits, info.encoding), ("ed25519", 256, "spki"))

    def test_unknown_oid_returns_unknown(self):
        info = decode_dkim_key(b64(spki_with_oid(bytes.fromhex("2a03"), b"\x01\x02")))
        self.assertEqual((info.key_type, info.bits, info.encoding), ("unknown", None, "spki"))

    def test_rsa_leading_zero_in_modulus_is_handled(self):
        modulus = b"\x00" + b"\x80" + b"\x00" * 63  # 512-bit modulus with sign byte
        info = decode_dkim_key(b64(rsa_pkcs1(modulus, b"\x01\x00\x01")))
        self.assertEqual(info.bits, 512)

    def test_rsa_key_type_argument_still_parses_spki(self):
        info = decode_dkim_key(SPKI2048, "ed25519")
        self.assertEqual(info.key_type, "rsa")


class InvalidKeyTests(unittest.TestCase):
    def assert_parse_error(self, p_value, key_type="rsa", fragment=None):
        with self.assertRaises(KeyParseError) as ctx:
            decode_dkim_key(p_value, key_type)
        if fragment:
            self.assertIn(fragment, str(ctx.exception))

    def test_empty_p_value(self):
        self.assert_parse_error("", fragment="empty")

    def test_whitespace_p_value(self):
        self.assert_parse_error("   \n\t", fragment="empty")

    def test_invalid_base64(self):
        self.assert_parse_error("not valid base64!!", fragment="not valid base64")

    def test_base64_but_not_der(self):
        self.assert_parse_error(b64(b"hello world"), fragment="DER")

    def test_empty_der_after_decode(self):
        with self.assertRaises(KeyParseError) as ctx:
            parse_public_key(b"")
        self.assertIn("empty key", str(ctx.exception))

    def test_truncated_der_length(self):
        self.assert_parse_error(b64(b"\x30\x82\x01"), fragment="truncated DER: length")

    def test_unsupported_long_length(self):
        self.assert_parse_error(b64(b"\x30\x85\x00\x00\x00\x00\x00"), fragment="unsupported DER length")

    def test_trailing_bytes_after_key(self):
        der = base64.b64decode(SPKI2048) + b"\x00"
        self.assert_parse_error(b64(der), fragment="trailing bytes after key")

    def test_non_sequence_top_level(self):
        self.assert_parse_error(b64(_tlv(0x04, b"\x00")), fragment="not a DER SEQUENCE")

    def test_truncated_tlv_value(self):
        self.assert_parse_error(b64(b"\x30\x05\x02\x01"), fragment="truncated DER: value")

    def test_algorithm_not_an_oid(self):
        alg = _tlv(0x30, _tlv(0x02, b"\x01"))
        der = _tlv(0x30, alg + _tlv(0x03, b"\x00\x01\x02"))
        self.assert_parse_error(b64(der), fragment="unrecognized public key structure")

    def test_ed25519_spki_wrong_length(self):
        self.assert_parse_error(b64(ed25519_spki(b"\x01" * 31)), fragment="Ed25519 key must be 32 bytes")

    def test_ed25519_raw_wrong_length(self):
        self.assert_parse_error(b64(b"\x07" * 31), key_type="ed25519")

    def test_rsa_exponent_one(self):
        key = rsa_pkcs1(b"\x80" + b"\x00" * 63, b"\x01")
        self.assert_parse_error(b64(key), fragment="exponent")

    def test_rsa_exponent_even(self):
        key = rsa_pkcs1(b"\x80" + b"\x00" * 63, b"\x02")
        self.assert_parse_error(b64(key), fragment="exponent")

    def test_rsa_empty_modulus(self):
        key = rsa_pkcs1(b"", b"\x01\x00\x01")
        self.assert_parse_error(b64(key), fragment="empty")

    def test_rsa_tiny_modulus(self):
        key = rsa_pkcs1(b"\x01" * 8, b"\x01\x00\x01")
        self.assert_parse_error(b64(key), fragment="too small")

    def test_rsa_wrong_field_type(self):
        der = _tlv(0x30, _tlv(0x02, b"\x01" * 64) + _tlv(0x04, b"\x01\x00\x01"))
        self.assert_parse_error(b64(der), fragment="must be INTEGER")

    def test_rsa_extra_field(self):
        der = rsa_pkcs1(b"\x80" + b"\x00" * 63, b"\x01\x00\x01")
        inner = der[2:]
        extra = _tlv(0x30, inner + _tlv(0x02, b"\x01"))
        self.assert_parse_error(b64(extra), fragment="trailing bytes inside RSA key")

    def test_spki_with_invalid_rsa_body(self):
        alg = _tlv(0x30, _tlv(0x06, bytes.fromhex("2a864886f70d010101")) + _tlv(0x05, b""))
        der = _tlv(0x30, alg + _tlv(0x03, b"\x00abc"))
        self.assert_parse_error(b64(der))

    def test_pkcs1_trailing_bytes(self):
        key = rsa_pkcs1(b"\x80" + b"\x00" * 63, b"\x01\x00\x01")
        self.assert_parse_error(b64(key + b"\x00"), fragment="trailing bytes after key")


class FingerprintTests(unittest.TestCase):
    def test_fingerprint_length_and_hex(self):
        fp = key_fingerprint(SPKI2048)
        self.assertEqual(len(fp), 16)
        int(fp, 16)

    def test_fingerprint_ignores_whitespace(self):
        self.assertEqual(key_fingerprint(SPKI2048), key_fingerprint(SPKI2048[:50] + " \n" + SPKI2048[50:]))

    def test_fingerprint_differs_for_different_keys(self):
        self.assertNotEqual(key_fingerprint(SPKI512), key_fingerprint(SPKI2048))

    def test_fingerprint_is_deterministic(self):
        self.assertEqual(key_fingerprint(SPKI1024), key_fingerprint(SPKI1024))


if __name__ == "__main__":
    unittest.main()
