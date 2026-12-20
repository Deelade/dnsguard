"""Tests for zone JSON parsing, validation and audit orchestration."""

import json
import os
import tempfile
import unittest

from dnsguard.engine import audit_path, audit_zone, load_zone, parse_zone
from dnsguard.models import AuditResult, Finding, SEVERITIES, ZoneError
from support import SPKI512, base_records, drop, rec, replace, write_zone, zone_data


class ParseZoneTests(unittest.TestCase):
    def test_minimal_zone(self):
        zone = parse_zone(zone_data("example.test", [rec("TXT", "example.test", "v=spf1 -all")]))
        self.assertEqual(zone.domain, "example.test")
        self.assertEqual(len(zone.records), 1)
        self.assertEqual(zone.records[0], zone.records[0])
        self.assertEqual(zone.records[0].type, "TXT")

    def test_domain_is_lowercased_and_dot_stripped(self):
        zone = parse_zone({"domain": "Example.TEST.", "records": []})
        self.assertEqual(zone.domain, "example.test")

    def test_record_name_is_normalized(self):
        zone = parse_zone(zone_data("example.test", [rec("TXT", "Mail.Example.TEST.", "x")]))
        self.assertEqual(zone.records[0].name, "mail.example.test")

    def test_record_type_is_uppercased(self):
        zone = parse_zone(zone_data("example.test", [rec("txt", "example.test", "x")]))
        self.assertEqual(zone.records[0].type, "TXT")

    def test_record_value_is_stripped(self):
        zone = parse_zone(zone_data("example.test", [rec("TXT", "example.test", "  v=spf1 -all  ")]))
        self.assertEqual(zone.records[0].value, "v=spf1 -all")

    def test_value_keeps_inner_spaces(self):
        zone = parse_zone(zone_data("example.test", [rec("TXT", "example.test", "v=DMARC1;  p=reject")]))
        self.assertEqual(zone.records[0].value, "v=DMARC1;  p=reject")

    def test_unknown_types_are_kept(self):
        zone = parse_zone(zone_data("example.test", [rec("SRV", "_sip._tcp.example.test", "0 5 5060 sip.example.test")]))
        self.assertEqual(zone.records[0].type, "SRV")

    def test_record_indexes_are_preserved(self):
        zone = parse_zone(zone_data("example.test", [rec("A", "a.example.test", "1.1.1.1"), rec("AAAA", "b.example.test", "::1")]))
        self.assertEqual([r.index for r in zone.records], [0, 1])

    def test_empty_records_list_allowed(self):
        zone = parse_zone(zone_data("example.test", []))
        self.assertEqual(zone.records, ())

    def test_txt_helper_filters_type_and_name(self):
        records = [
            rec("TXT", "example.test", "v=spf1 -all"),
            rec("TXT", "_dmarc.example.test", "v=DMARC1; p=reject"),
            rec("A", "example.test", "203.0.113.1"),
        ]
        zone = parse_zone(zone_data("example.test", records))
        self.assertEqual(len(zone.txt("example.test")), 1)
        self.assertEqual(zone.txt("example.test")[0].value, "v=spf1 -all")

    def test_of_type_case_insensitive(self):
        zone = parse_zone(zone_data("example.test", [rec("MX", "example.test", "10 mail.example.test")]))
        self.assertEqual(len(zone.of_type("mx")), 1)

    def test_of_type_without_name_returns_all(self):
        records = [rec("A", "a.example.test", "1.1.1.1"), rec("A", "b.example.test", "1.1.1.2"), rec("MX", "example.test", "10 mail.example.test")]
        zone = parse_zone(zone_data("example.test", records))
        self.assertEqual(len(zone.of_type("A")), 2)


class ZoneValidationErrorTests(unittest.TestCase):
    def assert_error(self, data, fragment):
        with self.assertRaises(ZoneError) as ctx:
            parse_zone(data)
        self.assertIn(fragment, str(ctx.exception))

    def test_data_is_list(self):
        self.assert_error([], "JSON object")

    def test_data_is_string(self):
        self.assert_error("zone", "JSON object")

    def test_data_is_number(self):
        self.assert_error(42, "JSON object")

    def test_data_is_none(self):
        self.assert_error(None, "JSON object")

    def test_missing_domain(self):
        self.assert_error({"records": []}, "domain")

    def test_empty_domain(self):
        self.assert_error({"domain": "", "records": []}, "domain")

    def test_whitespace_domain(self):
        self.assert_error({"domain": "   ", "records": []}, "domain")

    def test_non_string_domain(self):
        self.assert_error({"domain": 5, "records": []}, "domain")

    def test_domain_with_space(self):
        self.assert_error({"domain": "bad domain.test", "records": []}, "domain")

    def test_missing_records(self):
        self.assert_error({"domain": "example.test"}, "records")

    def test_records_not_list_dict(self):
        self.assert_error({"domain": "example.test", "records": {}}, "records")

    def test_records_not_list_string(self):
        self.assert_error({"domain": "example.test", "records": "x"}, "records")

    def test_records_none(self):
        self.assert_error({"domain": "example.test", "records": None}, "records")

    def test_record_not_object(self):
        self.assert_error(zone_data("example.test", ["TXT"]), "record 0: must be an object")

    def test_missing_type(self):
        self.assert_error(zone_data("example.test", [{"name": "a", "value": "b"}]), "missing 'type'")

    def test_missing_name(self):
        self.assert_error(zone_data("example.test", [{"type": "TXT", "value": "b"}]), "missing 'name'")

    def test_missing_value(self):
        self.assert_error(zone_data("example.test", [{"type": "TXT", "name": "a"}]), "missing 'value'")

    def test_non_string_type(self):
        self.assert_error(zone_data("example.test", [{"type": 1, "name": "a", "value": "b"}]), "'type' must be a string")

    def test_non_string_name(self):
        self.assert_error(zone_data("example.test", [{"type": "TXT", "name": 1, "value": "b"}]), "'name' must be a string")

    def test_non_string_value(self):
        self.assert_error(zone_data("example.test", [{"type": "TXT", "name": "a", "value": 1}]), "'value' must be a string")

    def test_empty_type(self):
        self.assert_error(zone_data("example.test", [rec("   ", "a.test", "b")]), "empty 'type'")

    def test_empty_name(self):
        self.assert_error(zone_data("example.test", [rec("TXT", "   ", "b")]), "empty 'name'")

    def test_error_names_record_index(self):
        records = [rec("TXT", "a.test", "ok"), {"type": "TXT", "name": "b.test"}]
        self.assert_error(zone_data("example.test", records), "record 1: missing 'value'")


class LoadZoneTests(unittest.TestCase):
    def test_load_missing_file(self):
        with self.assertRaises(ZoneError) as ctx:
            load_zone("/nonexistent/path/zone.json")
        self.assertIn("cannot read", str(ctx.exception))

    def test_load_invalid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bad.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("{ not json")
            with self.assertRaises(ZoneError) as ctx:
                load_zone(path)
        self.assertIn("invalid JSON", str(ctx.exception))

    def test_load_valid_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_zone(tmp, zone_data("example.test", base_records()))
            zone = load_zone(path)
        self.assertEqual(zone.domain, "example.test")
        self.assertEqual(len(zone.records), 7)

    def test_audit_path_returns_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_zone(tmp, zone_data("example.test", base_records()))
            result = audit_path(path)
        self.assertIsInstance(result, AuditResult)
        self.assertEqual(result.domain, "example.test")
        self.assertEqual(result.findings, ())


class AuditOrderTests(unittest.TestCase):
    def test_findings_sorted_by_severity(self):
        weak = drop(base_records(), "TXT", "s1._domainkey.example.test")
        weak = replace(weak, "TXT", "example.test", "v=spf1 ~all")
        weak = replace(weak, "TXT", "_dmarc.example.test", "v=DMARC1; p=none; pct=50")
        result = audit_zone(parse_zone(zone_data("example.test", weak)))
        ranks = [SEVERITIES.index(f.severity) for f in result.findings]
        self.assertEqual(ranks, sorted(ranks))

    def test_same_severity_sorted_by_rule_id(self):
        records = [r for r in base_records() if not (r["type"] == "TXT" and r["name"] == "_dmarc.example.test")]
        records.append(rec("TXT", "_dmarc.example.test", "v=DMARC1; p=none; pct=50"))
        result = audit_zone(parse_zone(zone_data("example.test", records)))
        medium_ids = [f.rule_id for f in result.findings if f.severity == "medium"]
        self.assertEqual(medium_ids, sorted(medium_ids))

    def test_critical_finding_comes_first(self):
        records = base_records()
        records = replace(records, "TXT", "s1._domainkey.example.test", "v=DKIM1; k=rsa; p=" + SPKI512)
        result = audit_zone(parse_zone(zone_data("example.test", records)))
        self.assertEqual(result.findings[0].rule_id, "DNSG-013")
        self.assertEqual(result.findings[0].severity, "critical")


class ModelTests(unittest.TestCase):
    def _finding(self, severity):
        return Finding("DNSG-001", severity, "t", "d", "r", {})

    def test_clean_result_score_100_grade_a(self):
        result = AuditResult("example.test", ())
        self.assertEqual((result.score(), result.grade(), result.penalty()), (100, "A", 0))

    def test_grade_boundaries_with_direct_penalties(self):
        # one medium (6), two low (2+2) => penalty 10 => score 90 => A
        result = AuditResult("x", (self._finding("medium"), self._finding("low"), self._finding("low")))
        self.assertEqual((result.score(), result.grade()), (90, "A"))

    def test_high_finding_gives_b(self):
        result = AuditResult("x", (self._finding("high"),))  # penalty 12 => 88 => B
        self.assertEqual((result.score(), result.grade()), (88, "B"))

    def test_grade_c(self):
        result = AuditResult("x", (self._finding("high"), self._finding("high"), self._finding("medium")))
        self.assertEqual((result.score(), result.grade()), (70, "C"))

    def test_grade_d(self):
        result = AuditResult("x", (self._finding("high"), self._finding("high"), self._finding("medium"), self._finding("low")))
        self.assertEqual((result.score(), result.grade()), (68, "D"))

    def test_grade_f(self):
        result = AuditResult("x", (self._finding("high"), self._finding("high"), self._finding("high"), self._finding("high"), self._finding("high")))
        self.assertEqual((result.score(), result.grade()), (40, "F"))

    def test_score_never_negative(self):
        result = AuditResult("x", tuple(self._finding("critical") for _ in range(6)))
        self.assertEqual((result.score(), result.grade()), (0, "F"))

    def test_summary_counts(self):
        result = AuditResult("x", (self._finding("critical"), self._finding("high"), self._finding("low"), self._finding("low")))
        self.assertEqual(result.summary(), {"total": 4, "critical": 1, "high": 1, "medium": 0, "low": 2})


if __name__ == "__main__":
    unittest.main()
