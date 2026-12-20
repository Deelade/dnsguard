"""Tests for the text and JSON renderers."""

import json
import unittest

from dnsguard import __version__
from dnsguard.engine import audit_path
from dnsguard.formats import FORMATS, build_report, format_json, format_rules_text, format_text, render
from dnsguard.models import AuditResult, Finding
from dnsguard.rules import RULES
from support import EXAMPLES, base_zone, drop, replace

D = "example.test"


class TextFormatTests(unittest.TestCase):
    def test_clean_text_report(self):
        text = format_text(audit_path(EXAMPLES / "strong.json"))
        self.assertIn("dnsguard 1.0.0: audited example.com: score 100/100 (grade A), 0 findings", text)
        self.assertIn("No findings.", text)

    def test_singular_finding_word(self):
        text = format_text(audit_path(EXAMPLES / "lookups.json"))
        self.assertIn("1 finding (critical 0, high 1, medium 0, low 0)", text)

    def test_weak_report_contains_finding_blocks(self):
        result = base_zone(lambda rs: replace(rs, "TXT", D, "v=spf1 ~all"))
        text = format_text(result)
        self.assertIn("[LOW] DNSG-003 SPF uses softfail (~all)", text)
        self.assertIn("  Evidence: record=v=spf1 ~all; all_qualifier=~", text)
        self.assertIn("  Fix: Move to -all once every legitimate sender is listed.", text)

    def test_text_starts_with_header_line(self):
        text = format_text(audit_path(EXAMPLES / "strong.json"))
        self.assertTrue(text.startswith(f"dnsguard {__version__}:"))

    def test_text_ends_with_newline(self):
        self.assertTrue(format_text(base_zone()).endswith("\n"))


class JsonFormatTests(unittest.TestCase):
    def test_clean_json_report(self):
        report = json.loads(format_json(audit_path(EXAMPLES / "strong.json")))
        self.assertEqual(report["tool"], "dnsguard")
        self.assertEqual(report["version"], __version__)
        self.assertEqual(report["domain"], "example.com")
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "A")
        self.assertEqual(report["summary"], {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})
        self.assertEqual(report["findings"], [])

    def test_weak_json_report_counts(self):
        report = json.loads(format_json(audit_path(EXAMPLES / "weak-dkim.json")))
        self.assertEqual(report["domain"], "weak.test")
        self.assertEqual(report["score"], 49)
        self.assertEqual(report["grade"], "F")
        self.assertEqual(report["summary"], {"total": 8, "critical": 1, "high": 0, "medium": 3, "low": 4})
        self.assertEqual(len(report["findings"]), 8)

    def test_json_finding_shape(self):
        report = json.loads(format_json(audit_path(EXAMPLES / "lookups.json")))
        finding = report["findings"][0]
        self.assertEqual(finding["rule_id"], "DNSG-005")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(
            set(finding),
            {"rule_id", "severity", "title", "detail", "remediation", "evidence"},
        )
        self.assertEqual(finding["evidence"]["count"], 11)

    def test_build_report_matches_format_json(self):
        result = audit_path(EXAMPLES / "missing.json")
        self.assertEqual(build_report(result), json.loads(format_json(result)))

    def test_json_report_is_indented_and_newline_terminated(self):
        text = format_json(base_zone())
        self.assertIn("\n  \"tool\": \"dnsguard\",", text)
        self.assertTrue(text.endswith("\n"))


class RenderTests(unittest.TestCase):
    def test_formats_tuple(self):
        self.assertEqual(FORMATS, ("text", "json"))

    def test_render_text(self):
        result = base_zone()
        self.assertEqual(render(result, "text"), format_text(result))

    def test_render_json(self):
        result = base_zone()
        self.assertEqual(render(result, "json"), format_json(result))

    def test_render_unknown_format_raises(self):
        with self.assertRaises(ValueError):
            render(base_zone(), "sarif")


class RulesTextTests(unittest.TestCase):
    def test_rules_text_lists_every_rule_once(self):
        text = format_rules_text()
        for index in range(1, 23):
            rule_id = f"DNSG-{index:03d}"
            self.assertEqual(text.count(rule_id), 1, rule_id)

    def test_rules_text_has_all_ids_from_catalog(self):
        text = format_rules_text()
        self.assertEqual(len(RULES), 22)
        for rule in RULES:
            self.assertIn(rule.id, text)

    def test_rules_text_includes_descriptions_and_fixes(self):
        text = format_rules_text()
        self.assertIn("Missing SPF record", text)
        self.assertIn("Fix:", text)

    def test_rule_severities_are_valid(self):
        for rule in RULES:
            self.assertIn(rule.severity, ("critical", "high", "medium", "low"), rule.id)

    def test_rule_ids_are_stable_and_unique(self):
        ids = [rule.id for rule in RULES]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(ids, [f"DNSG-{i:03d}" for i in range(1, 23)])


class EvidenceTextTests(unittest.TestCase):
    def test_evidence_formats_lists_and_dicts(self):
        finding = Finding("DNSG-X", "low", "t", "d", "r", {"a": [1, 2], "b": "x", "c": {"d": True}})
        result = AuditResult("example.test", (finding,))
        text = format_text(result)
        self.assertIn('Evidence: a=[1, 2]; b=x; c={"d": true}', text)


if __name__ == "__main__":
    unittest.main()
