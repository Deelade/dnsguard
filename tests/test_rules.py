"""Tests for every DNSG rule and the scoring model."""

import base64
import unittest

from support import (
    PKCS1_512,
    PKCS1_1024,
    SPKI512,
    SPKI1024,
    SPKI2048,
    add,
    base_zone,
    drop,
    replace,
    rule_ids,
)

D = "example.test"


def z(mutate=None, domain=D):
    return base_zone(mutate, domain)


def dkim(p_value, selector="s1", key_type="rsa"):
    return f"v=DKIM1; k={key_type}; p={p_value}"


class CleanZoneTests(unittest.TestCase):
    def test_base_zone_has_no_findings(self):
        result = z()
        self.assertEqual(rule_ids(result), [])
        self.assertEqual(result.score(), 100)
        self.assertEqual(result.grade(), "A")

    def test_base_zone_with_other_domain_is_clean(self):
        result = base_zone(domain="other.example")
        self.assertEqual(rule_ids(result), [])


class SpfRuleTests(unittest.TestCase):
    def test_missing_spf(self):
        ids = rule_ids(z(lambda rs: drop(rs, "TXT", D)))
        self.assertIn("DNSG-001", ids)

    def test_verification_txt_does_not_count_as_spf(self):
        def m(rs):
            rs = drop(rs, "TXT", D)
            return add(rs, "TXT", D, "google-site-verification=abc123")

        self.assertIn("DNSG-001", rule_ids(z(m)))

    def test_spf_on_other_name_does_not_count(self):
        def m(rs):
            rs = drop(rs, "TXT", D)
            return add(rs, "TXT", "sub." + D, "v=spf1 -all")

        self.assertIn("DNSG-001", rule_ids(z(m)))

    def test_missing_spf_severity_high(self):
        result = z(lambda rs: drop(rs, "TXT", D))
        finding = next(f for f in result.findings if f.rule_id == "DNSG-001")
        self.assertEqual(finding.severity, "high")

    def test_spf_plus_all(self):
        result = z(lambda rs: replace(rs, "TXT", D, "v=spf1 ip4:203.0.113.0/24 +all"))
        ids = rule_ids(result)
        self.assertIn("DNSG-002", ids)
        self.assertNotIn("DNSG-003", ids)
        finding = next(f for f in result.findings if f.rule_id == "DNSG-002")
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.evidence["all_qualifier"], "+")

    def test_spf_bare_all(self):
        self.assertIn("DNSG-002", rule_ids(z(lambda rs: replace(rs, "TXT", D, "v=spf1 all"))))

    def test_spf_minus_all_is_clean(self):
        ids = rule_ids(z(lambda rs: replace(rs, "TXT", D, "v=spf1 ip4:203.0.113.0/24 -all")))
        self.assertEqual(ids, [])

    def test_spf_softfail(self):
        result = z(lambda rs: replace(rs, "TXT", D, "v=spf1 ~all"))
        self.assertIn("DNSG-003", rule_ids(result))
        finding = next(f for f in result.findings if f.rule_id == "DNSG-003")
        self.assertEqual(finding.severity, "low")

    def test_spf_plus_all_is_not_softfail(self):
        self.assertNotIn("DNSG-003", rule_ids(z(lambda rs: replace(rs, "TXT", D, "v=spf1 +all"))))

    def test_spf_without_all(self):
        result = z(lambda rs: replace(rs, "TXT", D, "v=spf1 include:_spf.example.test"))
        self.assertIn("DNSG-004", rule_ids(result))
        finding = next(f for f in result.findings if f.rule_id == "DNSG-004")
        self.assertEqual(finding.severity, "medium")

    def test_spf_ip4_only_without_all(self):
        self.assertIn("DNSG-004", rule_ids(z(lambda rs: replace(rs, "TXT", D, "v=spf1 ip4:203.0.113.0/24"))))

    def test_spf_question_all_is_no_enforcement(self):
        ids = rule_ids(z(lambda rs: replace(rs, "TXT", D, "v=spf1 ?all")))
        self.assertIn("DNSG-004", ids)
        self.assertNotIn("DNSG-002", ids)
        self.assertNotIn("DNSG-003", ids)

    def test_spf_redirect_without_all_is_allowed(self):
        ids = rule_ids(z(lambda rs: replace(rs, "TXT", D, "v=spf1 redirect=_spf.example.test")))
        self.assertNotIn("DNSG-004", ids)

    def test_spf_ten_includes_not_flagged(self):
        value = "v=spf1 " + " ".join(f"include:x{i}.example.test" for i in range(10)) + " -all"
        ids = rule_ids(z(lambda rs: replace(rs, "TXT", D, value)))
        self.assertNotIn("DNSG-005", ids)

    def test_spf_eleven_includes_flagged(self):
        value = "v=spf1 " + " ".join(f"include:x{i}.example.test" for i in range(11)) + " -all"
        result = z(lambda rs: replace(rs, "TXT", D, value))
        self.assertIn("DNSG-005", rule_ids(result))
        finding = next(f for f in result.findings if f.rule_id == "DNSG-005")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.evidence["count"], 11)
        self.assertEqual(len(finding.evidence["chain"]), 11)

    def test_spf_nested_lookup_overflow(self):
        def m(rs):
            rs = replace(rs, "TXT", D, "v=spf1 " + " ".join(f"include:x{i}.example.test" for i in range(5)) + " -all")
            for i in range(5):
                rs = add(rs, "TXT", f"x{i}.example.test", "v=spf1 include:y1 include:y2 -all")
            return rs

        ids = rule_ids(z(m))
        self.assertIn("DNSG-005", ids)

    def test_spf_nested_include_counts_toward_limit(self):
        def m(rs):
            rs = replace(rs, "TXT", "_spf.example.test", "v=spf1 include:x0.example.test include:x1.example.test include:x2.example.test include:x3.example.test include:x4.example.test include:x5.example.test include:x6.example.test include:x7.example.test include:x8.example.test -all")
            return rs

        # base top record includes _spf (1) + 9 nested includes = 10, no overflow
        self.assertNotIn("DNSG-005", rule_ids(z(m)))

    def test_spf_invalid_mechanism(self):
        result = z(lambda rs: replace(rs, "TXT", D, "v=spf1 foo -all"))
        self.assertIn("DNSG-006", rule_ids(result))
        finding = next(f for f in result.findings if f.rule_id == "DNSG-006")
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.evidence["terms"][0]["term"], "foo")

    def test_spf_invalid_ip4(self):
        self.assertIn("DNSG-006", rule_ids(z(lambda rs: replace(rs, "TXT", D, "v=spf1 ip4:999.1.1.1 -all"))))

    def test_spf_invalid_include(self):
        self.assertIn("DNSG-006", rule_ids(z(lambda rs: replace(rs, "TXT", D, "v=spf1 include: -all"))))

    def test_spf_qualified_redirect_invalid(self):
        self.assertIn("DNSG-006", rule_ids(z(lambda rs: replace(rs, "TXT", D, "v=spf1 +redirect=_spf.example.test -all"))))

    def test_spf_multiple_invalid_terms(self):
        result = z(lambda rs: replace(rs, "TXT", D, "v=spf1 foo bar -all"))
        finding = next(f for f in result.findings if f.rule_id == "DNSG-006")
        self.assertEqual(len(finding.evidence["terms"]), 2)

    def test_spf_valid_record_has_no_invalid_finding(self):
        self.assertNotIn("DNSG-006", rule_ids(z()))

    def test_multiple_spf_records(self):
        result = z(lambda rs: add(rs, "TXT", D, "v=spf1 ip4:203.0.113.0/24 -all"))
        self.assertIn("DNSG-007", rule_ids(result))
        finding = next(f for f in result.findings if f.rule_id == "DNSG-007")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.evidence["count"], 2)

    def test_non_spf_txt_does_not_count_as_second_spf(self):
        ids = rule_ids(z(lambda rs: add(rs, "TXT", D, "google-site-verification=abc")))
        self.assertNotIn("DNSG-007", ids)

    def test_uppercase_spf_prefix_is_detected(self):
        result = z(lambda rs: replace(rs, "TXT", D, "V=SPF1 -all"))
        ids = rule_ids(result)
        self.assertNotIn("DNSG-001", ids)
        self.assertNotIn("DNSG-004", ids)


class DmarcRuleTests(unittest.TestCase):
    def test_missing_dmarc(self):
        result = z(lambda rs: drop(rs, "TXT", "_dmarc." + D))
        self.assertIn("DNSG-008", rule_ids(result))
        finding = next(f for f in result.findings if f.rule_id == "DNSG-008")
        self.assertEqual(finding.severity, "high")

    def test_dmarc_at_wrong_name(self):
        def m(rs):
            rs = drop(rs, "TXT", "_dmarc." + D)
            return add(rs, "TXT", D, "v=DMARC1; p=reject; rua=mailto:a@example.test")

        self.assertIn("DNSG-008", rule_ids(z(m)))

    def test_txt_without_version_is_not_dmarc(self):
        ids = rule_ids(z(lambda rs: replace(rs, "TXT", "_dmarc." + D, "p=reject; rua=mailto:a@example.test")))
        self.assertIn("DNSG-008", ids)

    def test_p_none(self):
        result = z(lambda rs: replace(rs, "TXT", "_dmarc." + D, "v=DMARC1; p=none; rua=mailto:dmarc@example.test"))
        ids = rule_ids(result)
        self.assertEqual(ids, ["DNSG-009"])
        self.assertEqual(result.findings[0].severity, "medium")

    def test_p_quarantine_is_clean(self):
        ids = rule_ids(z(lambda rs: replace(rs, "TXT", "_dmarc." + D, "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.test")))
        self.assertEqual(ids, [])

    def test_p_reject_is_clean(self):
        self.assertEqual(rule_ids(z()), [])

    def test_p_none_case_insensitive(self):
        self.assertIn("DNSG-009", rule_ids(z(lambda rs: replace(rs, "TXT", "_dmarc." + D, "v=DMARC1; P=NONE; rua=mailto:a@example.test"))))

    def test_pct_below_100(self):
        result = z(lambda rs: replace(rs, "TXT", "_dmarc." + D, "v=DMARC1; p=reject; pct=50; rua=mailto:a@example.test"))
        ids = rule_ids(result)
        self.assertEqual(ids, ["DNSG-010"])
        self.assertEqual(result.findings[0].severity, "low")
        self.assertEqual(result.findings[0].evidence["pct"], 50)

    def test_pct_99(self):
        self.assertIn("DNSG-010", rule_ids(z(lambda rs: replace(rs, "TXT", "_dmarc." + D, "v=DMARC1; p=reject; pct=99; rua=mailto:a@example.test"))))

    def test_pct_zero(self):
        self.assertIn("DNSG-010", rule_ids(z(lambda rs: replace(rs, "TXT", "_dmarc." + D, "v=DMARC1; p=reject; pct=0; rua=mailto:a@example.test"))))

    def test_pct_100_is_clean(self):
        ids = rule_ids(z(lambda rs: replace(rs, "TXT", "_dmarc." + D, "v=DMARC1; p=reject; pct=100; rua=mailto:a@example.test")))
        self.assertEqual(ids, [])

    def test_no_pct_is_clean(self):
        self.assertEqual(rule_ids(z()), [])

    def test_pct_non_integer(self):
        result = z(lambda rs: replace(rs, "TXT", "_dmarc." + D, "v=DMARC1; p=reject; pct=abc; rua=mailto:a@example.test"))
        self.assertIn("DNSG-010", rule_ids(result))
        finding = next(f for f in result.findings if f.rule_id == "DNSG-010")
        self.assertEqual(finding.evidence["pct"], "abc")

    def test_missing_rua(self):
        result = z(lambda rs: replace(rs, "TXT", "_dmarc." + D, "v=DMARC1; p=reject"))
        ids = rule_ids(result)
        self.assertEqual(ids, ["DNSG-011"])
        self.assertEqual(result.findings[0].severity, "medium")

    def test_empty_rua(self):
        self.assertIn("DNSG-011", rule_ids(z(lambda rs: replace(rs, "TXT", "_dmarc." + D, "v=DMARC1; p=reject; rua="))))

    def test_rua_present_is_clean(self):
        self.assertEqual(rule_ids(z()), [])

    def test_combined_p_none_pct_no_rua(self):
        result = z(lambda rs: replace(rs, "TXT", "_dmarc." + D, "v=DMARC1; p=none; pct=50"))
        ids = sorted(rule_ids(result))
        self.assertEqual(ids, ["DNSG-009", "DNSG-010", "DNSG-011"])


class DkimRuleTests(unittest.TestCase):
    SEL1 = "s1._domainkey." + D
    SEL2 = "s2._domainkey." + D

    def test_no_dkim_records(self):
        result = z(lambda rs: drop(rs, "TXT", self.SEL1))
        ids = rule_ids(result)
        self.assertEqual(ids, ["DNSG-012"])
        self.assertEqual(result.findings[0].severity, "medium")

    def test_dkim_for_other_domain_not_counted(self):
        def m(rs):
            rs = drop(rs, "TXT", self.SEL1)
            return add(rs, "TXT", "s1._domainkey.other.test", dkim(SPKI2048))

        self.assertIn("DNSG-012", rule_ids(z(m)))

    def test_revoked_key_empty_p(self):
        result = z(lambda rs: replace(rs, "TXT", self.SEL1, "v=DKIM1; k=rsa; p="))
        ids = rule_ids(result)
        self.assertEqual(ids, ["DNSG-012"])
        self.assertEqual(result.findings[0].evidence["revoked"], ["s1"])

    def test_missing_p_tag_is_invalid_and_no_usable_key(self):
        result = z(lambda rs: replace(rs, "TXT", self.SEL1, "v=DKIM1; k=rsa"))
        ids = rule_ids(result)
        self.assertIn("DNSG-015", ids)
        self.assertIn("DNSG-012", ids)
        finding = next(f for f in result.findings if f.rule_id == "DNSG-015")
        self.assertIn("no p= tag", finding.evidence["keys"][0]["reason"])

    def test_512_bit_key_is_critical(self):
        result = z(lambda rs: replace(rs, "TXT", self.SEL1, dkim(SPKI512)))
        ids = rule_ids(result)
        self.assertIn("DNSG-013", ids)
        self.assertNotIn("DNSG-014", ids)
        finding = next(f for f in result.findings if f.rule_id == "DNSG-013")
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.evidence["keys"], [{"selector": "s1", "bits": 512}])

    def test_512_bit_pkcs1_key_is_critical(self):
        self.assertIn("DNSG-013", rule_ids(z(lambda rs: replace(rs, "TXT", self.SEL1, dkim(PKCS1_512)))))

    def test_1024_bit_spki_key_is_medium(self):
        result = z(lambda rs: replace(rs, "TXT", self.SEL1, dkim(SPKI1024)))
        ids = rule_ids(result)
        self.assertIn("DNSG-014", ids)
        self.assertNotIn("DNSG-013", ids)
        finding = next(f for f in result.findings if f.rule_id == "DNSG-014")
        self.assertEqual(finding.evidence["keys"], [{"selector": "s1", "bits": 1024}])

    def test_1024_bit_pkcs1_key_is_medium(self):
        self.assertIn("DNSG-014", rule_ids(z(lambda rs: replace(rs, "TXT", self.SEL1, dkim(PKCS1_1024)))))

    def test_2048_bit_key_is_clean(self):
        self.assertEqual(rule_ids(z()), [])

    def test_invalid_base64_key(self):
        result = z(lambda rs: replace(rs, "TXT", self.SEL1, "v=DKIM1; k=rsa; p=!!!notbase64"))
        ids = rule_ids(result)
        self.assertIn("DNSG-015", ids)
        self.assertIn("DNSG-012", ids)
        finding = next(f for f in result.findings if f.rule_id == "DNSG-015")
        self.assertEqual(finding.severity, "medium")
        self.assertIn("base64", finding.evidence["keys"][0]["reason"])

    def test_valid_base64_invalid_der(self):
        bad = base64.b64encode(b"hello").decode("ascii")
        self.assertIn("DNSG-015", rule_ids(z(lambda rs: replace(rs, "TXT", self.SEL1, dkim(bad)))))

    def test_same_key_reused_across_selectors(self):
        result = z(lambda rs: add(rs, "TXT", self.SEL2, dkim(SPKI2048)))
        ids = rule_ids(result)
        self.assertEqual(ids, ["DNSG-016"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, "low")
        self.assertEqual(finding.evidence["keys"][0]["selectors"], ["s1", "s2"])
        self.assertEqual(len(finding.evidence["keys"][0]["fingerprint"]), 16)

    def test_different_keys_are_not_reused(self):
        result = z(lambda rs: add(rs, "TXT", self.SEL2, dkim(SPKI1024)))
        ids = rule_ids(result)
        self.assertNotIn("DNSG-016", ids)
        self.assertIn("DNSG-014", ids)

    def test_single_selector_no_reuse(self):
        self.assertNotIn("DNSG-016", rule_ids(z()))

    def test_reuse_detected_with_whitespace_in_key(self):
        spaced = SPKI2048[:60] + " \n" + SPKI2048[60:]
        result = z(lambda rs: add(rs, "TXT", self.SEL2, dkim(spaced)))
        self.assertIn("DNSG-016", rule_ids(result))

    def test_two_selectors_with_512_bit_key(self):
        def m(rs):
            rs = replace(rs, "TXT", self.SEL1, dkim(SPKI512))
            return add(rs, "TXT", self.SEL2, dkim(SPKI512))

        ids = rule_ids(z(m))
        self.assertIn("DNSG-013", ids)
        self.assertIn("DNSG-016", ids)

    def test_ed25519_raw_key_is_clean(self):
        raw = base64.b64encode(b"\x05" * 32).decode("ascii")
        result = z(lambda rs: replace(rs, "TXT", self.SEL1, dkim(raw, key_type="ed25519")))
        self.assertEqual(rule_ids(result), [])

    def test_ed25519_bad_length_is_invalid(self):
        raw = base64.b64encode(b"\x05" * 31).decode("ascii")
        ids = rule_ids(z(lambda rs: replace(rs, "TXT", self.SEL1, dkim(raw, key_type="ed25519"))))
        self.assertIn("DNSG-015", ids)
        self.assertIn("DNSG-012", ids)

    def test_non_key_txt_next_to_dkim_record_is_ignored(self):
        def m(rs):
            rs = add(rs, "TXT", self.SEL1, "some other text")
            return rs

        self.assertEqual(rule_ids(z(m)), [])

    def test_second_selector_revoked_does_not_break_valid_one(self):
        def m(rs):
            return add(rs, "TXT", self.SEL2, "v=DKIM1; k=rsa; p=")

        result = z(m)
        self.assertEqual(rule_ids(result), [])


class MxRuleTests(unittest.TestCase):
    def test_missing_mx(self):
        result = z(lambda rs: drop(rs, "MX", D))
        ids = rule_ids(result)
        self.assertEqual(ids, ["DNSG-017"])
        self.assertEqual(result.findings[0].severity, "high")

    def test_only_invalid_mx_counts_as_missing(self):
        self.assertIn("DNSG-017", rule_ids(z(lambda rs: replace(rs, "MX", D, "not-an-mx"))))

    def test_invalid_preference_too_large(self):
        self.assertIn("DNSG-017", rule_ids(z(lambda rs: replace(rs, "MX", D, "99999 mail.example.test"))))

    def test_mx_target_without_a_record(self):
        result = z(lambda rs: drop(rs, "A", "mail." + D))
        ids = rule_ids(result)
        self.assertEqual(ids, ["DNSG-018"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.evidence["targets"], ["mail.example.test"])

    def test_mx_target_with_aaaa_record_is_ok(self):
        def m(rs):
            rs = drop(rs, "A", "mail." + D)
            return add(rs, "AAAA", "mail." + D, "2001:db8::10")

        self.assertNotIn("DNSG-018", rule_ids(z(m)))

    def test_external_mx_target_not_checked(self):
        self.assertNotIn("DNSG-018", rule_ids(z(lambda rs: replace(rs, "MX", D, "10 mx.external.test"))))

    def test_mx_target_deep_in_zone_checked(self):
        result = z(lambda rs: replace(rs, "MX", D, "10 mail.sub.example.test"))
        self.assertIn("DNSG-018", rule_ids(result))

    def test_two_targets_one_missing(self):
        result = z(lambda rs: add(rs, "MX", D, "20 backup.example.test"))
        finding = next(f for f in result.findings if f.rule_id == "DNSG-018")
        self.assertEqual(finding.evidence["targets"], ["backup.example.test"])

    def test_two_targets_both_with_a_records_ok(self):
        def m(rs):
            rs = add(rs, "MX", D, "20 backup.example.test")
            return add(rs, "A", "backup.example.test", "203.0.113.11")

        self.assertEqual(rule_ids(z(m)), [])

    def test_null_mx_alone(self):
        def m(rs):
            rs = drop(rs, "MX", D)
            return add(rs, "MX", D, "0 .")

        result = z(m)
        ids = rule_ids(result)
        self.assertEqual(ids, ["DNSG-019"])
        self.assertEqual(result.findings[0].severity, "low")

    def test_null_mx_mixed_with_real_mx(self):
        result = z(lambda rs: add(rs, "MX", D, "0 ."))
        ids = rule_ids(result)
        self.assertIn("DNSG-020", ids)
        self.assertNotIn("DNSG-019", ids)
        finding = next(f for f in result.findings if f.rule_id == "DNSG-020")
        self.assertEqual(finding.severity, "medium")

    def test_null_mx_mixed_and_real_target_missing_a(self):
        def m(rs):
            rs = add(rs, "MX", D, "0 .")
            return drop(rs, "A", "mail." + D)

        ids = rule_ids(z(m))
        self.assertIn("DNSG-020", ids)
        self.assertIn("DNSG-018", ids)
        self.assertNotIn("DNSG-019", ids)


class CaaRuleTests(unittest.TestCase):
    def test_missing_caa(self):
        result = z(lambda rs: drop(rs, "CAA", D))
        ids = rule_ids(result)
        self.assertEqual(ids, ["DNSG-021"])
        self.assertEqual(result.findings[0].severity, "low")

    def test_caa_on_other_name_not_counted(self):
        def m(rs):
            rs = drop(rs, "CAA", D)
            return add(rs, "CAA", "sub." + D, '0 issue "letsencrypt.org"')

        self.assertIn("DNSG-021", rule_ids(z(m)))

    def test_caa_present_is_clean(self):
        self.assertNotIn("DNSG-021", rule_ids(z()))

    def test_issuewild_counts_as_caa(self):
        ids = rule_ids(z(lambda rs: replace(rs, "CAA", D, '0 issuewild "letsencrypt.org"')))
        self.assertEqual(ids, [])

    def test_issue_semicolon_quoted(self):
        result = z(lambda rs: replace(rs, "CAA", D, '0 issue ";"'))
        ids = rule_ids(result)
        self.assertEqual(ids, ["DNSG-022"])
        self.assertEqual(result.findings[0].severity, "low")

    def test_issue_semicolon_unquoted(self):
        self.assertIn("DNSG-022", rule_ids(z(lambda rs: replace(rs, "CAA", D, "0 issue ;"))))

    def test_issue_semicolon_with_flags(self):
        self.assertIn("DNSG-022", rule_ids(z(lambda rs: replace(rs, "CAA", D, '128 issue ";"'))))

    def test_iodef_only_has_no_022(self):
        ids = rule_ids(z(lambda rs: replace(rs, "CAA", D, '0 iodef "mailto:security@example.test"')))
        self.assertNotIn("DNSG-022", ids)

    def test_multiple_caa_one_blocking(self):
        self.assertIn("DNSG-022", rule_ids(z(lambda rs: add(rs, "CAA", D, '0 issue ";"'))))

    def test_malformed_caa_does_not_crash(self):
        ids = rule_ids(z(lambda rs: replace(rs, "CAA", D, "bad")))
        self.assertEqual(ids, [])


class ZoneLevelTests(unittest.TestCase):
    def test_p_none_and_plus_all_score(self):
        def m(rs):
            rs = replace(rs, "TXT", D, "v=spf1 +all")
            return replace(rs, "TXT", "_dmarc." + D, "v=DMARC1; p=none; rua=mailto:dmarc@example.test")

        result = z(m)
        self.assertEqual(sorted(rule_ids(result)), ["DNSG-002", "DNSG-009"])
        # critical 25 + medium 6 = 31
        self.assertEqual(result.score(), 69)
        self.assertEqual(result.grade(), "D")

    def test_weak_zone_full_score(self):
        def m(rs):
            rs = replace(rs, "TXT", D, "v=spf1 ~all")
            rs = replace(rs, "TXT", "_dmarc." + D, "v=DMARC1; p=none; pct=50")
            rs = replace(rs, "TXT", "s1._domainkey." + D, dkim(SPKI512))
            rs = add(rs, "TXT", "s2._domainkey." + D, dkim(SPKI512))
            rs = drop(rs, "A", "mail." + D)
            return drop(rs, "CAA", D)

        result = z(m)
        ids = rule_ids(result)
        self.assertEqual(len(ids), 8)
        self.assertEqual(
            sorted(ids),
            ["DNSG-003", "DNSG-009", "DNSG-010", "DNSG-011", "DNSG-013", "DNSG-016", "DNSG-018", "DNSG-021"],
        )
        # low 2 + medium 6 + low 2 + medium 6 + critical 25 + low 2 + medium 6 + low 2 = 51
        self.assertEqual(result.score(), 49)
        self.assertEqual(result.grade(), "F")

    def test_rule_ids_are_unique(self):
        def m(rs):
            rs = replace(rs, "TXT", D, "v=spf1 ~all")
            rs = add(rs, "TXT", D, "v=spf1 ip4:203.0.113.0/24 -all")
            return drop(rs, "CAA", D)

        ids = rule_ids(z(m))
        self.assertEqual(len(ids), len(set(ids)))

    def test_finding_fields_are_populated(self):
        result = z(lambda rs: replace(rs, "TXT", D, "v=spf1 ~all"))
        finding = result.findings[0]
        self.assertEqual(finding.rule_id, "DNSG-003")
        self.assertTrue(finding.title)
        self.assertTrue(finding.detail)
        self.assertTrue(finding.remediation)
        self.assertIsInstance(finding.evidence, dict)

    def test_finding_to_dict_keys(self):
        result = z(lambda rs: replace(rs, "TXT", D, "v=spf1 ~all"))
        data = result.findings[0].to_dict()
        self.assertEqual(set(data), {"rule_id", "severity", "title", "detail", "remediation", "evidence"})


if __name__ == "__main__":
    unittest.main()
