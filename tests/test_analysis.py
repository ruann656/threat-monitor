"""Тесты этапа 2: поиск угроз в логах Suricata и оценка риска."""
import json
import tempfile
import unittest
from pathlib import Path

import analysis
from data_sources import EVENT_COLUMNS, load_suricata_events
from settings import Settings

CVE_SIGNATURE = ("ET EXPLOIT Possible CVE-2021-41773 Apache HTTPD Path "
                 "Traversal Attempt")
WEIGHTS = {"cvss": 0.4, "vt": 0.3, "log": 0.3}


def make_event(event_type, src_ip, **extra):
    """Событие в том же виде, в каком его возвращает flatten_event."""
    event = {column: None for column in EVENT_COLUMNS}
    event.update(event_type=event_type, src_ip=src_ip)
    event.update(extra)
    return event


def alert(src_ip, signature="ET SCAN Potential SSH Scan", severity=2):
    """Срабатывание сигнатуры Suricata."""
    return make_event("alert", src_ip, signature=signature,
                      severity=severity, dest_ip="192.168.10.15",
                      dest_port=22)


def dns_query(src_ip, name="example.com"):
    """DNS-запрос."""
    return make_event("dns", src_ip, dns_type="query", dns_rrname=name)


class SuspiciousIpsTest(unittest.TestCase):
    """Поиск подозрительных IP-адресов в логах."""

    def test_alerts_at_threshold_are_flagged(self):
        events = [alert("198.51.100.1") for _ in range(10)]
        stats = analysis.detect_suspicious_ips(events, 10, 50)
        self.assertEqual(stats["ip"].tolist(), ["198.51.100.1"])
        self.assertEqual(int(stats["alerts"].iloc[0]), 10)
        self.assertTrue(bool(stats["suspicious"].iloc[0]))

    def test_alerts_below_threshold_are_not_flagged(self):
        events = [alert("198.51.100.1") for _ in range(9)]
        stats = analysis.detect_suspicious_ips(events, 10, 50)
        self.assertEqual(len(stats), 1)
        self.assertFalse(bool(stats["suspicious"].iloc[0]))

    def test_dns_flood_is_flagged(self):
        events = [dns_query("198.51.100.7") for _ in range(50)]
        stats = analysis.detect_suspicious_ips(events, 10, 50)
        self.assertEqual(stats["ip"].tolist(), ["198.51.100.7"])
        self.assertEqual(int(stats["dns_queries"].iloc[0]), 50)
        self.assertTrue(bool(stats["suspicious"].iloc[0]))

    def test_internal_addresses_are_ignored(self):
        events = [alert("192.168.10.99") for _ in range(50)]
        stats = analysis.detect_suspicious_ips(events, 10, 50)
        self.assertEqual(len(stats), 0)

    def test_empty_log_gives_empty_table(self):
        stats = analysis.detect_suspicious_ips([], 10, 50)
        self.assertEqual(len(stats), 0)
        self.assertEqual(list(stats.columns),
                         ["ip", "alerts", "dns_queries", "total",
                          "suspicious"])

    def test_leaders_come_first(self):
        events = ([alert("198.51.100.1") for _ in range(5)]
                  + [alert("198.51.100.2") for _ in range(8)]
                  + [dns_query("198.51.100.3") for _ in range(4)])
        stats = analysis.detect_suspicious_ips(events, 10, 50)
        self.assertEqual(stats["ip"].tolist(),
                         ["198.51.100.2", "198.51.100.1", "198.51.100.3"])


class CveSearchTest(unittest.TestCase):
    """Поиск номеров CVE в сигнатурах и отбор опасных уязвимостей."""

    def test_cves_are_extracted_from_signatures(self):
        events = ([alert("203.0.113.5", CVE_SIGNATURE)] * 3
                  + [alert("198.51.100.1")] * 2)
        cves = analysis.extract_cves(events)
        self.assertEqual(list(cves), ["CVE-2021-41773"])
        self.assertEqual(cves["CVE-2021-41773"]["events"], 3)
        self.assertEqual(cves["CVE-2021-41773"]["src_ips"], {"203.0.113.5"})

    def test_only_dangerous_cves_are_kept(self):
        documents = {"CVE-2021-41773": {"cvss": 9.8},
                     "CVE-2014-0160": {"cvss": 7.5},
                     "CVE-2020-0001": {"cvss": None}}
        self.assertEqual(
            list(analysis.filter_dangerous_cves(documents, 9.0)),
            ["CVE-2021-41773"])
        self.assertEqual(
            list(analysis.filter_dangerous_cves(documents, 7.0)),
            ["CVE-2021-41773", "CVE-2014-0160"])


class RiskTest(unittest.TestCase):
    """Формула оценки риска."""

    def test_risk_level_boundaries(self):
        def level(score):
            return analysis.risk_level(score, 80, 60, 40)

        self.assertEqual(level(100), "критический")
        self.assertEqual(level(80), "критический")
        self.assertEqual(level(79.9), "высокий")
        self.assertEqual(level(60), "высокий")
        self.assertEqual(level(59.9), "средний")
        self.assertEqual(level(40), "средний")
        self.assertEqual(level(39.9), "низкий")
        self.assertEqual(level(0), "низкий")

    def test_all_factors_are_used(self):
        factors = {"cvss": 0.98, "vt": 0.6, "log": 1.0}
        score, used = analysis.calculate_risk(factors, WEIGHTS)
        # 100 * (0.4*0.98 + 0.3*0.6 + 0.3*1.0) / 1.0 = 87.2
        self.assertAlmostEqual(score, 87.2, places=1)
        self.assertEqual(set(used), {"cvss", "vt", "log"})

    def test_missing_factor_recalculates_weights(self):
        factors = {"cvss": None, "vt": 0.4, "log": 1.0}
        score, used = analysis.calculate_risk(factors, WEIGHTS)
        # 100 * (0.3*0.4 + 0.3*1.0) / (0.3 + 0.3) = 70.0
        self.assertAlmostEqual(score, 70.0, places=1)
        self.assertEqual(set(used), {"vt", "log"})

    def test_no_factors_gives_zero(self):
        self.assertEqual(analysis.calculate_risk({"vt": None}, WEIGHTS),
                         (0.0, {}))

    def test_frequency_factor(self):
        self.assertEqual(analysis.frequency_factor(0), 0.0)
        self.assertEqual(analysis.frequency_factor(1.0), 0.5)
        self.assertEqual(analysis.frequency_factor(2.0), 1.0)
        self.assertEqual(analysis.frequency_factor(5.0), 1.0)

    def test_vt_factor(self):
        self.assertEqual(analysis.vt_factor(15, 30), 0.5)
        self.assertEqual(analysis.vt_factor(90, 30), 1.0)
        self.assertEqual(analysis.vt_factor(10, 0), 0.0)

    def test_single_factor_cannot_reach_critical_level(self):
        result = analysis.assess_risk({"log": 1.0}, Settings())
        self.assertEqual(result["score"], 79.0)
        self.assertEqual(result["level"], "высокий")

    def test_cap_follows_critical_threshold(self):
        result = analysis.assess_risk({"log": 1.0},
                                      Settings(risk_critical=90))
        self.assertEqual(result["score"], 89.0)
        self.assertEqual(result["level"], "высокий")


class DescribeIpTest(unittest.TestCase):
    """Подробности об IP-адресе для отчёта — и на испорченных полях."""

    def test_corrupted_numbers_do_not_crash(self):
        events = [make_event("alert", "198.51.100.3", signature="ET SCAN NMAP",
                             severity="высокий", dest_port="22; rm")] * 3
        events += [alert("198.51.100.3")] * 2
        details = analysis.describe_ip(events, "198.51.100.3")
        self.assertEqual(details["alerts_count"], 5)
        self.assertEqual(details["max_severity"], 2)
        self.assertEqual(details["target_ports"], [22])

    def test_no_valid_numbers_gives_none(self):
        events = [make_event("alert", "198.51.100.3", severity=None,
                             dest_port="port")]
        details = analysis.describe_ip(events, "198.51.100.3")
        self.assertIsNone(details["max_severity"])
        self.assertEqual(details["target_ports"], [])

    def test_http_requests_are_listed(self):
        events = [make_event("alert", "203.0.113.5", signature="ET EXPLOIT x",
                             severity=1, dest_ip="192.168.10.5", dest_port=80,
                             http_url="/cgi-bin/.%2e/.%2e/bin/sh")]
        details = analysis.describe_ip(events, "203.0.113.5")
        self.assertEqual(details["http_requests"],
                         ["/cgi-bin/.%2e/.%2e/bin/sh"])


class StrangeLogTest(unittest.TestCase):
    """Странные, но корректные JSON-строки в логе не ломают анализ."""

    def test_complex_values_do_not_break_analysis(self):
        lines = [
            json.dumps({"event_type": "alert", "src_ip": "198.51.100.4",
                        "alert": {"signature": ["not", "a", "string"],
                                  "severity": 2}}),
            json.dumps({"event_type": "dns", "src_ip": {"not": "an ip"},
                        "dns": {"type": "query",
                                "rrname": {"host": "example.com"}}}),
        ] * 10
        with tempfile.TemporaryDirectory() as folder:
            log_path = Path(folder) / "eve.json"
            log_path.write_text("\n".join(lines), encoding="utf-8")
            events, stats = load_suricata_events(log_path)
        self.assertEqual(stats["skipped"], 0)
        threats, ip_stats = analysis.analyze(events, FakeVirusTotal(),
                                             FakeVulners(), Settings())
        self.assertEqual([threat["id"] for threat in threats],
                         ["ip:198.51.100.4"])
        self.assertEqual(len(ip_stats), 1)


class SummarizeEventsTest(unittest.TestCase):
    """Сведения о логе для блока data отчёта."""

    def test_events_are_summarized(self):
        events = [alert("198.51.100.1")] * 12 + [dns_query("192.168.10.5")] * 3
        events.append(make_event("alert", "198.51.100.2",
                                 timestamp=1700000000))  # число вместо времени
        summary = analysis.summarize_events(events)
        self.assertEqual(summary["events_total"], 16)
        self.assertEqual(summary["alerts_total"], 13)
        self.assertEqual(summary["by_type"], {"alert": 13, "dns": 3})
        self.assertEqual(summary["external_ips"], 2)
        self.assertEqual(summary["top_signatures"][0]["events"], 12)
        self.assertEqual(summary["alert_targets"], ["192.168.10.15"])
        # время не в виде строки ISO не ломает подсчёт
        self.assertEqual(set(summary["time_range"]), {"first", "last"})

    def test_empty_log_gives_zero_summary(self):
        summary = analysis.summarize_events([])
        self.assertEqual(summary["events_total"], 0)
        self.assertIsNone(summary["time_range"])
        self.assertEqual(summary["top_signatures"], [])


class FakeVirusTotal:
    """Заглушка VirusTotal: отвечает только по одному адресу."""

    mode = "examples"

    def __init__(self):
        self.asked = []

    def check_ip(self, ip):
        self.asked.append(ip)
        if ip == "203.0.113.77":
            return {"malicious": 15, "source": "example"}
        return None


class FakeVulners:
    """Заглушка Vulners: знает только один CVE, свежих бюллетеней нет."""

    def get_cve(self, cve_id):
        if cve_id != "CVE-2021-41773":
            return None
        return {"id": cve_id, "title": "CVE-2021-41773",
                "description": "Path traversal", "cvss": 9.8,
                "cvss_vector": "", "published": "2021-10-05", "url": ""}

    def search_top_cves(self, cvss_threshold, days, limit):
        return []


class AnalyzeTest(unittest.TestCase):
    """Полный анализ на небольшом наборе событий."""

    def test_ip_and_vulnerability_are_correlated(self):
        events = ([alert("203.0.113.77", CVE_SIGNATURE, severity=1)]
                  * 20)
        events += [alert("192.168.10.5")] * 30  # свой адрес — игнорируется
        vt_client = FakeVirusTotal()
        threats, _ = analysis.analyze(events, vt_client, FakeVulners(),
                                      Settings())
        self.assertEqual([threat["id"] for threat in threats],
                         ["cve:CVE-2021-41773", "ip:203.0.113.77"])
        cve_threat, ip_threat = threats

        # IP: события Suricata + репутация VirusTotal + CVE из сигнатур.
        self.assertEqual(vt_client.asked, ["203.0.113.77"])
        self.assertEqual(ip_threat["virustotal"]["malicious"], 15)
        self.assertEqual(ip_threat["suricata"]["alerts_count"], 20)
        self.assertEqual(ip_threat["suricata"]["cves"], ["CVE-2021-41773"])
        self.assertIn("http_requests", ip_threat["suricata"])
        # 100 * (0.4*0.98 + 0.3*0.5 + 0.3*1.0) = 84.2
        self.assertEqual(ip_threat["risk"]["score"], 84.2)
        self.assertEqual(ip_threat["risk"]["level"], "критический")

        # Уязвимость: CVSS из Vulners + число попыток в логах.
        self.assertEqual(cve_threat["suricata"]["events"], 20)
        self.assertEqual(cve_threat["suricata"]["src_ips"], ["203.0.113.77"])
        # 100 * (0.4*0.98 + 0.3*1.0) / (0.4 + 0.3) = 98.9
        self.assertEqual(cve_threat["risk"]["score"], 98.9)
        self.assertEqual(cve_threat["risk"]["level"], "критический")

    def test_threats_without_virus_total_data_are_still_scored(self):
        events = [alert("198.51.100.3") for _ in range(10)]
        threats, _ = analysis.analyze(events, FakeVirusTotal(), FakeVulners(),
                                      Settings())
        self.assertEqual(len(threats), 1)
        threat = threats[0]
        self.assertIsNone(threat["virustotal"])
        # 100 * (0.3*0.5) / 0.3 = 50.0 — только фактор логов
        self.assertEqual(threat["risk"]["score"], 50.0)
        self.assertEqual(threat["risk"]["level"], "средний")

    def test_log_only_threat_is_high_not_critical(self):
        # Об адресе известно только из логов: одного фактора недостаточно
        # для критического уровня, даже если превышение двукратное.
        events = [alert("198.51.100.4") for _ in range(20)]
        threats, _ = analysis.analyze(events, FakeVirusTotal(), FakeVulners(),
                                      Settings())
        self.assertEqual(threats[0]["risk"]["factors"], {"log": 1.0})
        self.assertEqual(threats[0]["risk"]["score"], 79.0)
        self.assertEqual(threats[0]["risk"]["level"], "высокий")


if __name__ == "__main__":
    unittest.main()
