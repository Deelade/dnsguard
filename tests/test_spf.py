"""Tests for SPF parsing and DNS lookup counting."""

import unittest

from dnsguard.spf import count_lookups, parse_spf


def spf(value: str):
    return parse_spf("v=spf1 " + value)


def report(value: str, domain: str = "example.test", mapping=None):
    return count_lookups(spf(value), domain, mapping or {})


class SpfParseTests(unittest.TestCase):
    def test_plus_all(self):
        record = spf("+all")
        self.assertEqual(record.all_qualifier, "+")
        self.assertTrue(record.terms[0].valid)

    def test_bare_all_defaults_to_plus(self):
        self.assertEqual(spf("all").all_qualifier, "+")

    def test_minus_all(self):
        self.assertEqual(spf("-all").all_qualifier, "-")

    def test_tilde_all(self):
        self.assertEqual(spf("~all").all_qualifier, "~")

    def test_question_all(self):
        self.assertEqual(spf("?all").all_qualifier, "?")

    def test_no_all_is_none(self):
        self.assertIsNone(spf("ip4:203.0.113.0/24").all_qualifier)

    def test_version_token_is_excluded(self):
        record = parse_spf("v=spf1 -all")
        self.assertEqual(len(record.terms), 1)
        self.assertEqual(record.terms[0].kind, "all")

    def test_include_valid(self):
        term = spf("include:_spf.example.test -all").terms[0]
        self.assertTrue(term.valid)
        self.assertEqual((term.kind, term.value), ("include", "_spf.example.test"))

    def test_include_missing_value(self):
        term = spf("include:").terms[0]
        self.assertFalse(term.valid)

    def test_include_invalid_domain(self):
        self.assertFalse(spf("include:-bad.example").terms[0].valid)

    def test_include_invalid_character(self):
        self.assertFalse(spf("include:bad!.example").terms[0].valid)

    def test_include_preserves_value_case(self):
        term = spf("include:_SPF.Example.test").terms[0]
        self.assertTrue(term.valid)
        self.assertEqual(term.value, "_SPF.Example.test")

    def test_a_alone_valid(self):
        term = spf("a").terms[0]
        self.assertTrue(term.valid)
        self.assertEqual(term.value, "")

    def test_a_with_domain_and_cidr_valid(self):
        term = spf("a:example.test/24").terms[0]
        self.assertTrue(term.valid)
        self.assertEqual(term.value, "example.test/24")

    def test_a_with_dual_cidr_valid(self):
        self.assertTrue(spf("a:example.test/24/64").terms[0].valid)

    def test_a_with_shorthand_cidr_valid(self):
        self.assertTrue(spf("a/24").terms[0].valid)

    def test_a_cidr_out_of_range(self):
        self.assertFalse(spf("a:example.test/33").terms[0].valid)

    def test_a_shorthand_cidr_out_of_range(self):
        self.assertFalse(spf("a/99").terms[0].valid)

    def test_a_dual_cidr_second_out_of_range(self):
        self.assertFalse(spf("a:example.test/24/129").terms[0].valid)

    def test_a_invalid_domain(self):
        self.assertFalse(spf("a:bad!.example").terms[0].valid)

    def test_mx_alone_valid(self):
        self.assertTrue(spf("mx").terms[0].valid)

    def test_mx_with_domain_valid(self):
        self.assertTrue(spf("mx:example.test").terms[0].valid)

    def test_mx_with_cidr_valid(self):
        self.assertTrue(spf("mx:example.test/24").terms[0].valid)

    def test_mx_shorthand_cidr_valid(self):
        self.assertTrue(spf("mx/24").terms[0].valid)

    def test_mx_dual_cidr_valid(self):
        self.assertTrue(spf("mx:example.test/24/64").terms[0].valid)

    def test_mx_cidr_out_of_range(self):
        self.assertFalse(spf("mx:example.test/33").terms[0].valid)

    def test_ptr_alone_valid(self):
        self.assertTrue(spf("ptr").terms[0].valid)

    def test_ptr_with_domain_valid(self):
        self.assertTrue(spf("ptr:example.test").terms[0].valid)

    def test_ptr_invalid_domain(self):
        self.assertFalse(spf("ptr:bad!.example").terms[0].valid)

    def test_exists_valid(self):
        term = spf("exists:test.example.test").terms[0]
        self.assertTrue(term.valid)
        self.assertEqual(term.value, "test.example.test")

    def test_exists_missing_value(self):
        self.assertFalse(spf("exists:").terms[0].valid)

    def test_exists_invalid_domain(self):
        self.assertFalse(spf("exists:bad!.example").terms[0].valid)

    def test_ip4_network_valid(self):
        self.assertTrue(spf("ip4:203.0.113.0/24").terms[0].valid)

    def test_ip4_host_valid(self):
        self.assertTrue(spf("ip4:198.51.100.7").terms[0].valid)

    def test_ip4_bad_octet(self):
        self.assertFalse(spf("ip4:999.1.1.1").terms[0].valid)

    def test_ip4_bad_prefix(self):
        self.assertFalse(spf("ip4:203.0.113.0/33").terms[0].valid)

    def test_ip4_missing_value(self):
        self.assertFalse(spf("ip4:").terms[0].valid)

    def test_ip4_with_ipv6_value(self):
        self.assertFalse(spf("ip4:2001:db8::1").terms[0].valid)

    def test_ip6_network_valid(self):
        self.assertTrue(spf("ip6:2001:db8::/32").terms[0].valid)

    def test_ip6_loopback_valid(self):
        self.assertTrue(spf("ip6:::1").terms[0].valid)

    def test_ip6_invalid_text(self):
        self.assertFalse(spf("ip6:not-an-ip").terms[0].valid)

    def test_ip6_bad_prefix(self):
        self.assertFalse(spf("ip6:2001:db8::/129").terms[0].valid)

    def test_ip6_with_ipv4_value(self):
        self.assertFalse(spf("ip6:203.0.113.1").terms[0].valid)

    def test_unknown_mechanism(self):
        term = spf("foo").terms[0]
        self.assertFalse(term.valid)
        self.assertIn("unknown mechanism", term.reason)

    def test_unknown_mechanism_with_value(self):
        self.assertFalse(spf("bogus:x").terms[0].valid)

    def test_redirect_sets_field(self):
        record = spf("redirect=_spf.example.test")
        self.assertEqual(record.redirect, "_spf.example.test")
        self.assertTrue(record.terms[0].valid)

    def test_exp_is_valid_and_not_redirect(self):
        record = spf("exp=explain.example.test")
        self.assertIsNone(record.redirect)
        self.assertTrue(record.terms[0].valid)

    def test_redirect_missing_value(self):
        self.assertFalse(spf("redirect=").terms[0].valid)

    def test_redirect_invalid_domain(self):
        self.assertFalse(spf("redirect=bad!.example").terms[0].valid)

    def test_redirect_without_equals(self):
        self.assertFalse(spf("redirect").terms[0].valid)

    def test_qualified_modifier_invalid(self):
        self.assertFalse(spf("+redirect=_spf.example.test").terms[0].valid)

    def test_duplicate_redirect_second_invalid(self):
        record = spf("redirect=a.example.test redirect=b.example.test")
        self.assertTrue(record.terms[0].valid)
        self.assertFalse(record.terms[1].valid)
        self.assertEqual(record.redirect, "a.example.test")

    def test_duplicate_all_second_invalid(self):
        record = spf("+all -all")
        self.assertTrue(record.terms[0].valid)
        self.assertFalse(record.terms[1].valid)
        self.assertEqual(record.all_qualifier, "+")

    def test_all_with_value_invalid(self):
        self.assertFalse(spf("all:foo").terms[0].valid)

    def test_all_with_cidr_invalid(self):
        self.assertFalse(spf("-all/8").terms[0].valid)

    def test_qualifier_without_mechanism(self):
        self.assertFalse(spf("+").terms[0].valid)

    def test_tilde_without_mechanism(self):
        self.assertFalse(spf("~").terms[0].valid)

    def test_case_insensitive_mechanisms(self):
        record = spf("INCLUDE:_spf.example.test -ALL")
        self.assertEqual(record.terms[0].kind, "include")
        self.assertEqual(record.all_qualifier, "-")

    def test_qualifier_kept_on_mechanism(self):
        term = spf("~ip4:203.0.113.0/24").terms[0]
        self.assertTrue(term.valid)
        self.assertEqual(term.qualifier, "~")

    def test_raw_token_preserved(self):
        self.assertEqual(spf("ip4:203.0.113.1 -all").terms[0].raw, "ip4:203.0.113.1")

    def test_mixed_record_counts_terms(self):
        record = spf("ip4:203.0.113.0/24 include:_spf.example.test ~all")
        self.assertEqual(len(record.terms), 3)
        self.assertTrue(all(t.valid for t in record.terms))


class LookupCountTests(unittest.TestCase):
    def test_no_lookups(self):
        rep = report("ip4:203.0.113.0/24 -all")
        self.assertEqual((rep.total, rep.chain, rep.overflow), (0, (), False))

    def test_a_counts_one(self):
        self.assertEqual(report("a -all").total, 1)

    def test_mx_counts_one(self):
        self.assertEqual(report("mx -all").total, 1)

    def test_ptr_counts_one(self):
        self.assertEqual(report("ptr -all").total, 1)

    def test_exists_counts_one(self):
        self.assertEqual(report("exists:test.example.test -all").total, 1)

    def test_a_with_cidr_counts_one(self):
        self.assertEqual(report("a:example.test/24 -all").total, 1)

    def test_include_counts_one_without_zone_data(self):
        rep = report("include:_spf.example.test -all")
        self.assertEqual((rep.total, rep.chain), (1, ("include:_spf.example.test",)))

    def test_nested_include_counts(self):
        mapping = {
            "_spf.example.test": ["v=spf1 include:more.example.test -all"],
            "more.example.test": ["v=spf1 ip4:203.0.113.0/24 -all"],
        }
        rep = report("include:_spf.example.test -all", mapping=mapping)
        self.assertEqual(rep.total, 2)
        self.assertEqual(rep.chain, ("include:_spf.example.test", "include:more.example.test"))

    def test_three_levels_of_include(self):
        mapping = {
            "a.example.test": ["v=spf1 include:b.example.test -all"],
            "b.example.test": ["v=spf1 include:c.example.test -all"],
            "c.example.test": ["v=spf1 ip4:203.0.113.0/24 -all"],
        }
        rep = report("include:a.example.test -all", mapping=mapping)
        self.assertEqual(rep.total, 3)

    def test_redirect_counts_and_resolves(self):
        mapping = {
            "_spf.example.test": ["v=spf1 include:more.example.test -all"],
            "more.example.test": ["v=spf1 ip4:203.0.113.0/24 -all"],
        }
        rep = report("redirect=_spf.example.test", mapping=mapping)
        self.assertEqual(rep.total, 2)
        self.assertEqual(rep.chain, ("redirect:_spf.example.test", "include:more.example.test"))

    def test_redirect_unknown_target_counts_one(self):
        rep = report("redirect=unknown.example.test")
        self.assertEqual((rep.total, rep.chain), (1, ("redirect:unknown.example.test",)))

    def test_include_lookup_is_case_insensitive(self):
        mapping = {"spf.example.test": ["v=spf1 include:more.example.test -all"], "more.example.test": ["v=spf1 ip4:203.0.113.1 -all"]}
        rep = report("include:SPF.Example.test -all", mapping=mapping)
        self.assertEqual(rep.total, 2)

    def test_loop_terminates(self):
        mapping = {
            "a.loop.test": ["v=spf1 include:b.loop.test -all"],
            "b.loop.test": ["v=spf1 include:a.loop.test -all"],
        }
        rep = report("include:a.loop.test -all", domain="loop.test", mapping=mapping)
        self.assertEqual(rep.total, 3)
        self.assertEqual(len(rep.chain), 3)
        self.assertFalse(rep.overflow)

    def test_self_include_does_not_recurse(self):
        mapping = {"example.test": ["v=spf1 include:example.test -all"]}
        rep = report("include:example.test -all", mapping=mapping)
        self.assertEqual(rep.total, 1)

    def test_ten_lookups_no_overflow(self):
        value = " ".join(f"include:x{i}.example.test" for i in range(10)) + " -all"
        rep = report(value)
        self.assertEqual((rep.total, rep.overflow), (10, False))

    def test_eleven_lookups_overflow(self):
        value = " ".join(f"include:x{i}.example.test" for i in range(11)) + " -all"
        rep = report(value)
        self.assertEqual((rep.total, rep.overflow), (11, True))

    def test_overflow_stops_at_eleven(self):
        value = " ".join(f"include:x{i}.example.test" for i in range(20)) + " -all"
        rep = report(value)
        self.assertEqual((rep.total, len(rep.chain), rep.overflow), (11, 11, True))

    def test_nested_overflow(self):
        mapping = {f"x{i}.example.test": ["v=spf1 include:y1 include:y2 -all"] for i in range(5)}
        value = " ".join(f"include:x{i}.example.test" for i in range(5)) + " -all"
        rep = report(value, mapping=mapping)
        self.assertEqual((rep.total, rep.overflow), (11, True))

    def test_invalid_terms_not_counted(self):
        rep = report("ip4:999.1.1.1 include:good.example.test -all")
        self.assertEqual(rep.total, 1)

    def test_a_cidr_counts_one(self):
        rep = report("a:example.test/24 mx:example.test/24 -all")
        self.assertEqual(rep.total, 2)

    def test_chain_uses_raw_term_for_a(self):
        rep = report("a:example.test/24 -all")
        self.assertEqual(rep.chain, ("a:example.test/24",))

    def test_nested_chain_order_is_depth_first(self):
        mapping = {"x1.example.test": ["v=spf1 include:n1.example.test -all"], "n1.example.test": ["v=spf1 ip4:203.0.113.1 -all"]}
        rep = report("include:x1.example.test include:x2.example.test -all", mapping=mapping)
        self.assertEqual(rep.chain, ("include:x1.example.test", "include:n1.example.test", "include:x2.example.test"))

    def test_depth_limit_stops_deep_recursion(self):
        mapping = {f"d{i}.example.test": [f"v=spf1 include:d{i + 1}.example.test -all"] for i in range(1, 8)}
        rep = report("include:d1.example.test -all", mapping=mapping)
        self.assertEqual((rep.total, len(rep.chain)), (7, 7))

    def test_invalid_record_terms_do_not_crash(self):
        rep = report("foo redirect= -all")
        self.assertEqual(rep.total, 0)


if __name__ == "__main__":
    unittest.main()
