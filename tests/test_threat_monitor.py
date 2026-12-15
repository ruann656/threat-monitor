"""Сквозной тест: полный запуск threat_monitor.py в режиме --no-api."""
import contextlib
import io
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
        # Итоги анализа печатаются в консоль — в выводе тестов они лишние.
        with contextlib.redirect_stdout(io.StringIO()):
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

    def test_report_contains_data_from_every_source(self):
        self.run_tool()
        data = self.read_report()["data"]
        self.assertEqual(set(data), {"suricata", "virustotal", "vulners"})
        self.assertEqual(data["suricata"]["events_total"], 224)
        self.assertEqual(data["suricata"]["by_type"]["alert"], 69)
        self.assertTrue(data["virustotal"])
        self.assertIn("malicious", next(iter(data["virustotal"].values())))
        self.assertTrue(data["vulners"])
        self.assertIn("cvss", next(iter(data["vulners"].values())))

    def test_missing_log_does_not_crash(self):
        exit_code = self.run_tool(
            "--logs", str(self.output_dir / "nope.json"))
        self.assertEqual(exit_code, 0)
        report = self.read_report()
        self.assertTrue(report["sources"]["suricata"]["error"])
        # Остался один источник (примеры Vulners) — только свежие уязвимости.
        self.assertEqual(report["summary"]["threats_total"], 5)

    def test_corrupted_log_does_not_crash(self):
        # лог в Windows-1251: испорченные числа, вложенные объекты не того
        # типа, объект вместо строки, строка без JSON и пустая строка
        good = {"timestamp": "2026-12-09T21:03:12.000000+0000",
                "event_type": "alert", "src_ip": "203.0.113.9",
                "dest_ip": "192.168.10.15", "dest_port": "22; rm",
                "proto": "TCP",
                "alert": {"signature": "ET SCAN Potential SSH Scan",
                          "severity": "high"}}
        lines = [json.dumps(good)] * 10 + [
            '{"event_type":"alert","src_ip":"203.0.113.9","alert":"oops"}',
            '{"event_type":"dns","src_ip":"203.0.113.9","dns":{"type":"query",'
            '"rrname":{"host":"example.com"}}}',
            json.dumps({"event_type": "http", "src_ip": "203.0.113.9",
                        "http": {"http_user_agent": "Мозилла"}},
                       ensure_ascii=False),
            "", "not json at all"]
        log_path = self.output_dir / "corrupted.json"
        log_path.write_bytes("\n".join(lines).encode("cp1251"))
        exit_code = self.run_tool("--logs", str(log_path))
        self.assertEqual(exit_code, 0)
        report = self.read_report()
        self.assertEqual(report["sources"]["suricata"]["skipped"], 2)
        self.assertEqual(report["sources"]["suricata"]["blank"], 1)
        threats = {threat["indicator"]: threat
                   for threat in report["threats"]
                   if threat["type"] == "ip_address"}
        self.assertIn("203.0.113.9", threats)
        self.assertEqual(threats["203.0.113.9"]["suricata"]["target_ports"],
                         [])

    def test_meaningless_threshold_is_reset_to_default(self):
        exit_code = self.run_tool("--cvss-threshold", "-5", "--format", "json")
        self.assertEqual(exit_code, 0)
        report = self.read_report()
        self.assertEqual(report["settings"]["cvss_threshold"], 7.0)
        self.assertTrue(report["summary"]["threats_total"])

    def test_no_notify_keeps_mail_out_of_report_and_sends_nothing(self):
        configured = Settings(email_smtp_server="smtp.example.com",
                              email_from="bot@example.com",
                              email_to="admin@example.com")
        with mock.patch("threat_monitor.load_settings",
                        return_value=configured):
            with mock.patch("response.smtplib.SMTP") as smtp:
                with mock.patch("response.smtplib.SMTP_SSL") as smtp_ssl:
                    exit_code = self.run_tool("--no-notify", "--format",
                                              "json")
        self.assertEqual(exit_code, 0)
        smtp.assert_not_called()
        smtp_ssl.assert_not_called()
        mail_settings = self.read_report()["settings"]
        self.assertEqual(mail_settings["email_to"], "не задан")
        self.assertEqual(mail_settings["email_from"], "не задан")
        self.assertNotIn("@example.com", json.dumps(mail_settings))

    def test_report_never_contains_mail_addresses(self):
        # даже когда уведомления включены, адреса не попадают в отчёт
        configured = Settings(email_smtp_server="smtp.example.com",
                              email_from="bot@example.com",
                              email_to="admin@example.com")
        with mock.patch("threat_monitor.load_settings",
                        return_value=configured):
            with mock.patch("response.smtplib.SMTP") as smtp:
                exit_code = self.run_tool("--format", "json")
        self.assertEqual(exit_code, 0)
        smtp.assert_called_once()
        report_text = (self.output_dir / "report.json").read_text(
            encoding="utf-8")
        self.assertNotIn("@example.com", report_text)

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
