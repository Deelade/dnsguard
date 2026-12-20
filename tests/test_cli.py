"""End-to-end tests for the dnsguard command line interface."""

import json
import os
import tempfile
import unittest
from pathlib import Path

from dnsguard import __version__
from support import EXAMPLES, base_records, drop, replace, run_cli, write_text, write_zone, zone_data

D = "example.test"


class VersionAndUsageTests(unittest.TestCase):
    def test_version_flag(self):
        code, out, err = run_cli(["--version"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), f"dnsguard {__version__}")

    def test_no_arguments_is_usage_error(self):
        code, out, err = run_cli([])
        self.assertEqual(code, 2)
        self.assertIn("usage:", err)

    def test_audit_without_path_is_usage_error(self):
        code, out, err = run_cli(["audit"])
        self.assertEqual(code, 2)

    def test_unknown_format_is_usage_error(self):
        code, out, err = run_cli(["audit", str(EXAMPLES / "strong.json"), "--format", "sarif"])
        self.assertEqual(code, 2)

    def test_unknown_min_severity_is_usage_error(self):
        code, out, err = run_cli(["audit", str(EXAMPLES / "strong.json"), "--min-severity", "info"])
        self.assertEqual(code, 2)


class RulesCommandTests(unittest.TestCase):
    def test_rules_command_lists_all_rules(self):
        code, out, err = run_cli(["rules"])
        self.assertEqual(code, 0)
        for index in range(1, 23):
            self.assertEqual(out.count(f"DNSG-{index:03d}"), 1)
        self.assertIn("Missing SPF record", out)
        self.assertIn("Fix:", out)


class ExampleExitCodeTests(unittest.TestCase):
    def test_strong_example_exits_zero(self):
        code, out, err = run_cli(["audit", str(EXAMPLES / "strong.json")])
        self.assertEqual(code, 0)
        self.assertIn("score 100/100 (grade A), 0 findings", out)
        self.assertIn("No findings.", out)

    def test_missing_example_exits_one(self):
        code, out, err = run_cli(["audit", str(EXAMPLES / "missing.json")])
        self.assertEqual(code, 1)
        self.assertIn("dnsguard 1.0.0: audited nospf.example: score 68/100 (grade D), 4 findings", out)
        self.assertIn("[HIGH] DNSG-001 Missing SPF record", out)

    def test_lookups_example_exits_one(self):
        code, out, err = run_cli(["audit", str(EXAMPLES / "lookups.json")])
        self.assertEqual(code, 1)
        self.assertIn("1 finding (critical 0, high 1, medium 0, low 0)", out)
        self.assertIn("[HIGH] DNSG-005 SPF DNS lookup limit exceeded", out)

    def test_weak_example_exits_one(self):
        code, out, err = run_cli(["audit", str(EXAMPLES / "weak-dkim.json")])
        self.assertEqual(code, 1)
        self.assertIn("score 49/100 (grade F), 8 findings", out)
        self.assertIn("[CRITICAL] DNSG-013 DKIM RSA key shorter than 1024 bits", out)

    def test_lookups_with_critical_threshold_exits_zero(self):
        code, out, err = run_cli(["audit", str(EXAMPLES / "lookups.json"), "--min-severity", "critical"])
        self.assertEqual(code, 0)
        self.assertIn("DNSG-005", out)

    def test_missing_with_critical_threshold_exits_zero(self):
        code, out, err = run_cli(["audit", str(EXAMPLES / "missing.json"), "--min-severity", "critical"])
        self.assertEqual(code, 0)

    def test_weak_with_critical_threshold_exits_one(self):
        code, out, err = run_cli(["audit", str(EXAMPLES / "weak-dkim.json"), "--min-severity", "critical"])
        self.assertEqual(code, 1)


class LowSeverityThresholdTests(unittest.TestCase):
    def write_low_only_zone(self, directory):
        records = replace(base_records(D), "TXT", D, "v=spf1 ~all")
        return write_zone(directory, zone_data(D, records))

    def test_low_only_zone_with_default_threshold_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_low_only_zone(tmp)
            code, out, err = run_cli(["audit", path])
        self.assertEqual(code, 0)
        self.assertIn("[LOW] DNSG-003", out)

    def test_low_only_zone_with_low_threshold_exits_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_low_only_zone(tmp)
            code, out, err = run_cli(["audit", path, "--min-severity", "low"])
        self.assertEqual(code, 1)

    def test_low_only_zone_with_medium_threshold_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_low_only_zone(tmp)
            code, out, err = run_cli(["audit", path, "--min-severity", "medium"])
        self.assertEqual(code, 0)


class OutputTests(unittest.TestCase):
    def test_json_format_stdout(self):
        code, out, err = run_cli(["audit", str(EXAMPLES / "weak-dkim.json"), "--format", "json"])
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(report["tool"], "dnsguard")
        self.assertEqual(report["domain"], "weak.test")
        self.assertEqual(report["summary"]["total"], 8)
        self.assertEqual(len(report["findings"]), 8)

    def test_json_format_clean_zone(self):
        code, out, err = run_cli(["audit", str(EXAMPLES / "strong.json"), "--format", "json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["summary"], {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "A")

    def test_output_file_writes_json_and_prints_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "report.json"
            code, out, err = run_cli(["audit", str(EXAMPLES / "lookups.json"), "--format", "json", "-o", str(out_path)])
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            report = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(report["findings"][0]["rule_id"], "DNSG-005")

    def test_output_file_writes_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "report.txt"
            code, out, err = run_cli(["audit", str(EXAMPLES / "strong.json"), "-o", str(out_path)])
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            text = out_path.read_text(encoding="utf-8")
        self.assertIn("No findings.", text)

    def test_output_to_missing_directory_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "nope" / "report.txt"
            code, out, err = run_cli(["audit", str(EXAMPLES / "strong.json"), "-o", str(out_path)])
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err)
        self.assertEqual(out, "")


class ErrorHandlingTests(unittest.TestCase):
    def test_missing_file_exits_two(self):
        code, out, err = run_cli(["audit", "examples/does-not-exist.json"])
        self.assertEqual(code, 2)
        self.assertIn("dnsguard: error:", err)
        self.assertIn("cannot read", err)
        self.assertEqual(out, "")

    def test_invalid_json_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_text(tmp, "bad.json", "{ not json")
            code, out, err = run_cli(["audit", path])
        self.assertEqual(code, 2)
        self.assertIn("invalid JSON", err)
        self.assertEqual(out, "")

    def test_zone_missing_records_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_text(tmp, "zone.json", json.dumps({"domain": "example.test"}))
            code, out, err = run_cli(["audit", path])
        self.assertEqual(code, 2)
        self.assertIn("records", err)

    def test_zone_missing_domain_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_text(tmp, "zone.json", json.dumps({"records": []}))
            code, out, err = run_cli(["audit", path])
        self.assertEqual(code, 2)
        self.assertIn("domain", err)

    def test_empty_file_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_text(tmp, "empty.json", "")
            code, out, err = run_cli(["audit", path])
        self.assertEqual(code, 2)
        self.assertIn("invalid JSON", err)

    def test_error_output_goes_to_stderr_only(self):
        code, out, err = run_cli(["audit", "/definitely/not/here.json"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("dnsguard: error:"))


if __name__ == "__main__":
    unittest.main()
