"""Сквозной тест: полный запуск threat_monitor.py в режиме --no-api."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import threat_monitor
from settings import Settings

OUTPUT_FILES = (
    "report.json", "report.csv", "top_attackers.png", "risk_levels.png",
    "cvss_vulnerabilities.png", "blocked_ips.json", "threat_monitor.log",
)
ALL_LEVELS = {"критический", "высокий", "средний", "низкий"}


class EndToEndTest(unittest.TestCase):
    """Запуск всех четырёх этапов во временном каталоге."""

    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.output_dir = Path(temp_dir.name)
        # Настройки — только по умолчанию, без .env и ключей пользователя.
        patcher = mock.patch("threat_monitor.load_settings",
                             return_value=Settings())
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_tool(self, *extra):
        return threat_monitor.main(
            ["--no-api", "--output", str(self.output_dir), *extra])

    def read_report(self):
        return json.loads(
            (self.output_dir / "report.json").read_text(encoding="utf-8"))

    def test_full_run_creates_report_and_charts(self):
        exit_code = self.run_tool()
        self.assertEqual(exit_code, 0)
        for name in OUTPUT_FILES:
            self.assertTrue((self.output_dir / name).exists(), name)

    def test_report_contains_risk_score_and_level_for_every_threat(self):
        self.run_tool()
        report = self.read_report()
        self.assertGreater(report["summary"]["threats_total"], 0)
        self.assertEqual(report["sources"]["suricata"]["skipped"], 2)
        self.assertTrue(report["summary"]["blocked_ips"])
        for threat in report["threats"]:
            self.assertIn("score", threat["risk"])
            self.assertIn("level", threat["risk"])
            self.assertTrue(threat["response"])

    def test_threats_cover_all_risk_levels(self):
        self.run_tool()
        levels = {threat["risk"]["level"] for threat in
                  self.read_report()["threats"]}
        self.assertEqual(levels, ALL_LEVELS)

    def test_missing_log_does_not_crash(self):
        exit_code = self.run_tool(
            "--logs", str(self.output_dir / "nope.json"))
        self.assertEqual(exit_code, 0)
        report = self.read_report()
        self.assertTrue(report["sources"]["suricata"]["error"])
        # Остался один источник (примеры Vulners) — только свежие уязвимости.
        self.assertEqual(report["summary"]["threats_total"], 5)

    def test_report_format_json_only(self):
        self.run_tool("--format", "json")
        self.assertTrue((self.output_dir / "report.json").exists())
        self.assertFalse((self.output_dir / "report.csv").exists())

    def test_cvss_threshold_filters_vulnerabilities(self):
        self.run_tool("--cvss-threshold", "9.5", "--format", "json")
        threats = self.read_report()["threats"]
        cves = [threat for threat in threats
                if threat["type"] == "vulnerability"]
        self.assertTrue(cves)
        self.assertTrue(all(threat["cvss"] >= 9.5 for threat in cves))


if __name__ == "__main__":
    unittest.main()
