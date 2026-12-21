import json
import os
import tempfile
import unittest
import zipfile

from keyhound.reporter import write_report
from keyhound.scanner import mask, scan_apk

DEMO = os.path.join(os.path.dirname(__file__), "..", "samples", "demo.apk")


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.findings, self.stats = scan_apk(DEMO)
        self.ids = {finding["rule_id"] for finding in self.findings}

    def test_detects_secrets(self):
        for rule in ("SEC001", "SEC002", "SEC003", "SEC004", "SEC005", "SEC006", "SEC007"):
            with self.subTest(rule=rule):
                self.assertIn(rule, self.ids)

    def test_detects_storage_issues(self):
        for rule in ("STO001", "STO002", "STO003", "STO004", "STO005", "STO006", "STO007"):
            with self.subTest(rule=rule):
                self.assertIn(rule, self.ids)

    def test_secrets_are_masked(self):
        aws = next(f for f in self.findings if f["rule_id"] == "SEC001")
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", aws["match"])

    def test_mask_short_values(self):
        self.assertEqual(mask("abc"), "***")

    def test_abort_stops_scan(self):
        _, stats = scan_apk(DEMO, should_stop=lambda: True)
        self.assertTrue(stats["aborted"])
        self.assertEqual(stats["files_scanned"], 0)

    def test_empty_archive_scans_without_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            apk_path = os.path.join(directory, "empty.apk")
            with zipfile.ZipFile(apk_path, "w"):
                pass
            findings, stats = scan_apk(apk_path)
        self.assertEqual(findings, [])
        self.assertEqual(stats["files_total"], 0)
        self.assertFalse(stats["aborted"])

    def test_oversized_entry_is_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            apk_path = os.path.join(directory, "oversized.apk")
            with zipfile.ZipFile(apk_path, "w") as archive:
                archive.writestr("large.txt", b"12345")
            with mock.patch("keyhound.scanner.MAX_FILE_SIZE", 4):
                findings, stats = scan_apk(apk_path)
        self.assertEqual(findings, [])
        self.assertEqual(stats["files_skipped"], 1)
        self.assertEqual(stats["files_scanned"], 0)

    def test_aggregate_uncompressed_size_budget_is_enforced(self):
        with tempfile.TemporaryDirectory() as directory:
            apk_path = os.path.join(directory, "aggregate.apk")
            with zipfile.ZipFile(apk_path, "w") as archive:
                archive.writestr("first.txt", b"123")
                archive.writestr("second.txt", b"456")
            with unittest.mock.patch("keyhound.scanner.MAX_FILE_SIZE", 10), \
                 unittest.mock.patch("keyhound.scanner.MAX_TOTAL_UNCOMPRESSED_SIZE", 5):
                findings, stats = scan_apk(apk_path)
        self.assertEqual(stats["files_scanned"], 1)
        self.assertEqual(stats["files_skipped"], 1)
        self.assertEqual(stats["bytes_read"], 3)

    def test_archive_entry_count_limit_is_enforced(self):
        with tempfile.TemporaryDirectory() as directory:
            apk_path = os.path.join(directory, "many_entries.apk")
            with zipfile.ZipFile(apk_path, "w") as archive:
                archive.writestr("first.txt", b"one")
                archive.writestr("second.txt", b"two")
            with unittest.mock.patch("keyhound.scanner.MAX_ARCHIVE_ENTRIES", 1):
                _, stats = scan_apk(apk_path)
        self.assertEqual(stats["files_total"], 2)
        self.assertEqual(stats["files_scanned"], 1)
        self.assertEqual(stats["files_skipped"], 1)

    def test_invalid_archive_raises_bad_zip_file(self):
        with tempfile.TemporaryDirectory() as directory:
            apk_path = os.path.join(directory, "not-an-apk.apk")
            with open(apk_path, "wb") as output:
                output.write(b"not a zip archive")
            with self.assertRaises(zipfile.BadZipFile):
                scan_apk(apk_path)

    def test_report_is_valid_json_and_contains_masked_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            report_path = write_report("demo.apk", self.findings, self.stats, directory)
            with open(report_path, encoding="utf-8") as report_file:
                report = json.load(report_file)
        self.assertEqual(report["tool"], "KeyHound")
        self.assertEqual(report["target"], "demo.apk")
        self.assertEqual(report["findings"], self.findings)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
