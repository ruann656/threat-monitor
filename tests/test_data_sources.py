"""Тесты этапа 1: чтение логов Suricata и обработка ответов API."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import requests

import data_sources
from data_sources import (VulnersClient, VirusTotalClient, is_internal_ip,
                          load_suricata_events, normalize_cve,
                          parse_vt_attributes)

ALERT_LINE = {
    "timestamp": "2026-12-09T21:03:12.000000+0000", "event_type": "alert",
    "src_ip": "198.51.100.23", "dest_ip": "192.168.10.15", "dest_port": 22,
    "proto": "TCP",
    "alert": {"signature": "ET SCAN Potential SSH Scan", "severity": 2},
}
DNS_LINE = {
    "timestamp": "2026-12-09T21:03:13.000000+0000", "event_type": "dns",
    "src_ip": "192.168.10.101", "dest_ip": "192.168.10.2", "dest_port": 53,
    "proto": "UDP",
    "dns": {"type": "query", "rrname": "github.com", "rrtype": "A"},
}
VT_ANSWER = {
    "data": {
        "id": "198.51.100.1",
        "type": "ip_address",
        "attributes": {
            "country": "NL",
            "as_owner": "Example Hosting B.V.",
            "tags": ["scanner"],
            "last_analysis_stats": {
                "harmless": 58, "type-unsupported": 9, "suspicious": 2,
                "confirmed-timeout": 0, "timeout": 0, "failure": 1,
                "malicious": 12, "undetected": 23,
            },
        },
    }
}
VULNERS_ANSWER = {
    "result": "OK",
    "data": {
        "documents": {
            "CVE-2021-41773": {
                "id": ["CVE-2021-41773"], "type": "cve",
                "title": "CVE-2021-41773: Apache HTTP Server Path Traversal",
                "description": "A flaw was found in path normalization",
                "published": "2021-10-05T09:15:07",
                "cvss": {"score": 9.8,
                         "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                "href": "https://vulners.com/cve/CVE-2021-41773",
            }
        },
        "total": 1,
    },
}


def fake_answer(status_code, body):
    """Ответ API, который ведёт себя как requests.Response."""
    answer = mock.Mock()
    answer.status_code = status_code
    answer.json.return_value = body
    return answer


class SuricataLogTest(unittest.TestCase):
    """Чтение лога eve.json, в том числе повреждённого."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.log_path = Path(self.temp_dir.name) / "eve.json"

    def write_log(self, lines):
        self.log_path.write_text("\n".join(lines), encoding="utf-8")

    def test_events_are_read_and_broken_lines_skipped(self):
        self.write_log([json.dumps(ALERT_LINE),
                        '{"timestamp":"2026-12-09T21:03:13.0000',
                        json.dumps(DNS_LINE), ""])
        events, stats = load_suricata_events(self.log_path)
        self.assertEqual(len(events), 2)
        self.assertEqual(stats["skipped"], 1)
        self.assertEqual(stats["error"], "")
        # вложенные объекты alert и dns выровнены
        self.assertEqual(events[0]["signature"], "ET SCAN Potential SSH Scan")
        self.assertEqual(events[0]["severity"], 2)
        self.assertEqual(events[1]["dns_rrname"], "github.com")
        self.assertIsNone(events[1]["signature"])

    def test_missing_file_reports_error_instead_of_crash(self):
        events, stats = load_suricata_events(
            Path(self.temp_dir.name) / "missing.json")
        self.assertEqual(events, [])
        self.assertTrue(stats["error"])

    def test_empty_file_gives_no_events(self):
        self.write_log([])
        events, stats = load_suricata_events(self.log_path)
        self.assertEqual(events, [])
        self.assertEqual(stats["error"], "")

    def test_lines_without_event_type_are_skipped(self):
        self.write_log([json.dumps({"foo": "bar"}), json.dumps(ALERT_LINE)])
        events, stats = load_suricata_events(self.log_path)
        self.assertEqual(len(events), 1)
        self.assertEqual(stats["skipped"], 1)

    def test_broken_nested_object_skips_line(self):
        broken = ('{"event_type":"alert","src_ip":"198.51.100.5",'
                  '"alert":"oops"}')
        self.write_log([broken, json.dumps(ALERT_LINE)])
        events, stats = load_suricata_events(self.log_path)
        self.assertEqual(len(events), 1)
        self.assertEqual(stats["skipped"], 1)

    def test_blank_lines_are_counted(self):
        self.log_path.write_bytes(
            (json.dumps(ALERT_LINE) + "\n\n" + json.dumps(DNS_LINE)
             + "\n\n").encode("utf-8"))
        events, stats = load_suricata_events(self.log_path)
        self.assertEqual(len(events), 2)
        self.assertEqual(stats["total"], 4)
        self.assertEqual(stats["blank"], 2)
        self.assertEqual(stats["skipped"], 0)

    def test_complex_values_in_fields_are_dropped(self):
        strange = {"event_type": "alert", "src_ip": {"not": "an ip"},
                   "alert": {"signature": ["not", "a", "string"],
                             "severity": 2}}
        self.write_log([json.dumps(strange)])
        events, stats = load_suricata_events(self.log_path)
        self.assertEqual(len(events), 1)
        self.assertIsNone(events[0]["src_ip"])
        self.assertIsNone(events[0]["signature"])
        self.assertEqual(events[0]["severity"], 2)

    def test_non_utf8_bytes_do_not_crash(self):
        # строка с кириллицей, сохранённая в Windows-1251 внутри файла
        line = json.dumps(dict(DNS_LINE,
                               http={"http_user_agent": "Мозилла"}),
                          ensure_ascii=False)
        self.log_path.write_bytes(line.encode("cp1251") + b"\n"
                                  + json.dumps(ALERT_LINE).encode("utf-8"))
        events, stats = load_suricata_events(self.log_path)
        self.assertEqual(stats["error"], "")
        self.assertEqual(len(events), 2)

    def test_utf16_log_is_read(self):
        # так сохраняет текстовый файл PowerShell: UTF-16 с меткой BOM
        self.log_path.write_text(json.dumps(ALERT_LINE) + "\n"
                                 + json.dumps(DNS_LINE) + "\n",
                                 encoding="utf-16")
        events, stats = load_suricata_events(self.log_path)
        self.assertEqual(len(events), 2)
        self.assertEqual(stats["skipped"], 0)

    def test_utf8_with_bom_log_is_read(self):
        self.log_path.write_text(json.dumps(ALERT_LINE) + "\n",
                                 encoding="utf-8-sig")
        events, stats = load_suricata_events(self.log_path)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["signature"], "ET SCAN Potential SSH Scan")


class InternalIpTest(unittest.TestCase):
    """Отделение своих адресов от внешних."""

    def test_private_and_loopback_are_internal(self):
        for ip in ("192.168.10.15", "10.1.2.3", "172.16.5.5",
                   "172.31.255.1", "127.0.0.1"):
            self.assertTrue(is_internal_ip(ip), ip)

    def test_public_and_unknown_are_external(self):
        for ip in ("198.51.100.23", "203.0.113.77", "8.8.8.8",
                   "172.32.0.1", "not-an-ip", None):
            self.assertFalse(is_internal_ip(ip), ip)


class ApiClientTestCase(unittest.TestCase):
    """Общее для тестов клиентов API: файл с примерами и мок паузы."""

    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.folder = Path(temp_dir.name)
        self.write_examples("virustotal_examples.json", {
            "ips": {"198.51.100.1": {"malicious": 12}}})
        self.write_examples("vulners_examples.json", {
            "top_cves": [{"id": ["CVE-2026-000001"], "cvss": {"score": 9.5},
                          "published": "2026-12-01T00:00:00"}],
            "cves": {"CVE-2021-41773": {
                "id": ["CVE-2021-41773"], "cvss": {"score": 9.8},
                "published": "2021-10-05T09:15:07"}},
        })
        sleep = mock.patch("data_sources.time.sleep")
        sleep.start()
        self.addCleanup(sleep.stop)

    def write_examples(self, name, content):
        path = self.folder / name
        path.write_text(json.dumps(content), encoding="utf-8")
        return path

    def vt_client(self, api_key="test-key"):
        return VirusTotalClient(
            api_key=api_key, retry_delay=0,
            examples_file=self.folder / "virustotal_examples.json")

    def vulners_client(self, api_key="test-key"):
        return VulnersClient(
            api_key=api_key, retry_delay=0,
            examples_file=self.folder / "vulners_examples.json")


class VirusTotalClientTest(ApiClientTestCase):
    """Обработка ответов и ошибок API VirusTotal (на моках)."""

    def test_real_answer_is_parsed(self):
        client = self.vt_client()
        with mock.patch("data_sources.requests.get",
                        return_value=fake_answer(200, VT_ANSWER)) as get:
            data = client.check_ip("198.51.100.1")
        self.assertEqual(data["malicious"], 12)
        self.assertEqual(data["suspicious"], 2)
        self.assertEqual(data["harmless"], 58)
        self.assertEqual(data["source"], "api")
        self.assertEqual(get.call_count, 1)
        self.assertEqual(get.call_args.kwargs["headers"],
                         {"x-apikey": "test-key"})

    def test_endpoint_is_the_verified_api_v3_path(self):
        # путь /vtapi/ относится ко второй версии API и отвечает страницей
        # 404 — путь ниже проверен живым запросом
        client = self.vt_client()
        answer = fake_answer(200, VT_ANSWER)
        with mock.patch("data_sources.requests.get",
                        return_value=answer) as get:
            client.check_ip("198.51.100.1")
        self.assertEqual(
            get.call_args.args[0],
            "https://www.virustotal.com/api/v3/ip_addresses/198.51.100.1")

    def test_unknown_address_is_not_an_api_failure(self):
        client = self.vt_client()
        not_found = fake_answer(404, {"error": {
            "code": "NotFoundError",
            "message": 'IP address "198.51.100.7" not found.'}})
        answers = [not_found, fake_answer(200, VT_ANSWER)]
        with mock.patch("data_sources.requests.get",
                        side_effect=answers) as get:
            first = client.check_ip("198.51.100.7")
            second = client.check_ip("198.51.100.1")
        self.assertIsNone(first)
        self.assertEqual(second["source"], "api")
        self.assertEqual(get.call_count, 2)
        self.assertEqual(client.mode, "api")
        self.assertEqual(client.stats()["not_found"], 1)
        self.assertEqual(client.stats()["found"], 1)
        self.assertEqual(list(client.collected()), ["198.51.100.1"])

    def test_foreign_404_page_means_api_problem(self):
        # страница 404 без JSON — запрос не дошёл до API: это сбой
        client = self.vt_client()
        page = mock.Mock(status_code=404)
        page.json.side_effect = ValueError("not json")
        with mock.patch("data_sources.requests.get", return_value=page):
            data = client.check_ip("198.51.100.1")
        self.assertEqual(data["source"], "example")
        self.assertIn("404", client.stats()["reason"])

    def test_pause_is_kept_between_requests(self):
        client = self.vt_client()
        client.pause = 15
        answer = fake_answer(200, VT_ANSWER)
        with mock.patch("data_sources.requests.get", return_value=answer):
            with mock.patch("data_sources.time.sleep") as sleep:
                client.check_ip("198.51.100.1")
                client.check_ip("198.51.100.1")
        self.assertEqual(sleep.call_args_list, [mock.call(15)])

    def test_rate_limit_429_falls_back_to_examples(self):
        client = self.vt_client()
        answer = fake_answer(429, {"error": {"code": "QuotaExceededError"}})
        with mock.patch("data_sources.requests.get",
                        return_value=answer) as get:
            data = client.check_ip("198.51.100.1")
        self.assertEqual(get.call_count, 2)  # две попытки
        self.assertEqual(data["source"], "example")
        self.assertEqual(data["malicious"], 12)
        self.assertEqual(client.mode, "examples")
        self.assertTrue(any("429" in message
                            for message in client.stats()["errors"]))

    def test_timeout_falls_back_to_examples(self):
        client = self.vt_client()
        with mock.patch("data_sources.requests.get",
                        side_effect=requests.exceptions.Timeout):
            data = client.check_ip("198.51.100.1")
        self.assertEqual(data["source"], "example")
        self.assertEqual(client.mode, "examples")

    def test_unavailable_api_falls_back_to_examples(self):
        client = self.vt_client()
        with mock.patch("data_sources.requests.get",
                        side_effect=requests.exceptions.ConnectionError):
            data = client.check_ip("198.51.100.1")
        self.assertEqual(data["source"], "example")

    def test_wrong_key_is_not_retried(self):
        client = self.vt_client()
        answer = fake_answer(401, {"error": {"code": "WrongCredentials"}})
        with mock.patch("data_sources.requests.get",
                        return_value=answer) as get:
            data = client.check_ip("198.51.100.9")  # нет в примерах
        self.assertIsNone(data)
        self.assertEqual(get.call_count, 1)
        self.assertEqual(client.mode, "examples")

    def test_without_key_no_requests_are_sent(self):
        client = self.vt_client(api_key="")
        with mock.patch("data_sources.requests.get") as get:
            data = client.check_ip("198.51.100.1")
        get.assert_not_called()
        self.assertEqual(data["source"], "example")

    def test_unexpected_answer_format_falls_back_to_examples(self):
        client = self.vt_client()
        answer = fake_answer(200, {"data": {"attributes": "oops"}})
        with mock.patch("data_sources.requests.get", return_value=answer):
            data = client.check_ip("198.51.100.1")
        self.assertEqual(data["source"], "example")
        self.assertTrue(any("формат" in message
                            for message in client.stats()["errors"]))

    def test_offline_reason_names_the_real_error(self):
        client = self.vt_client()
        answer = fake_answer(401, {"error": {"code": "WrongCredentials"}})
        with mock.patch("data_sources.requests.get", return_value=answer):
            client.check_ip("198.51.100.9")
        self.assertIn("401", client.stats()["reason"])

    def test_unexpected_field_types_do_not_crash(self):
        data = parse_vt_attributes(
            {"last_analysis_stats": {"malicious": "много",
                                     "suspicious": None},
             "tags": "scanner", "country": ["NL"]}, source="api")
        self.assertEqual(data["malicious"], 0)
        self.assertEqual(data["suspicious"], 0)
        self.assertEqual(data["tags"], [])

    def test_broken_examples_file_does_not_crash(self):
        path = self.write_examples("vt_broken.json",
                                   {"ips": ["198.51.100.1"]})
        client = VirusTotalClient(api_key="", examples_file=path)
        self.assertIsNone(client.check_ip("198.51.100.1"))


class VulnersClientTest(ApiClientTestCase):
    """Обработка ответов и ошибок API Vulners (на моках)."""

    def test_cve_is_requested_and_parsed(self):
        client = self.vulners_client()
        answer = fake_answer(200, VULNERS_ANSWER)
        with mock.patch("data_sources.requests.post",
                        return_value=answer) as post:
            document = client.get_cve("CVE-2021-41773")
        self.assertEqual(document["cvss"], 9.8)
        self.assertEqual(document["published"], "2021-10-05")
        self.assertEqual(post.call_count, 1)
        self.assertEqual(post.call_args.kwargs["headers"],
                         {"X-Api-Key": "test-key"})
        self.assertEqual(post.call_args.kwargs["json"],
                         {"id": "CVE-2021-41773",
                          "fields": data_sources.VulnersClient.FIELDS})

    def test_cve_is_cached_and_not_requested_twice(self):
        client = self.vulners_client()
        answer = fake_answer(200, VULNERS_ANSWER)
        with mock.patch("data_sources.requests.post",
                        return_value=answer) as post:
            first = client.get_cve("CVE-2021-41773")
            second = client.get_cve("CVE-2021-41773")
        self.assertIs(first, second)
        self.assertEqual(post.call_count, 1)

    def test_unknown_cve_gives_none_without_error(self):
        client = self.vulners_client()
        answer = fake_answer(200, {"result": "OK",
                                   "data": {"documents": {}}})
        with mock.patch("data_sources.requests.post", return_value=answer):
            document = client.get_cve("CVE-0000-0000")
        self.assertIsNone(document)
        self.assertEqual(client.mode, "api")

    def test_unavailable_api_falls_back_to_examples(self):
        client = self.vulners_client()
        error = requests.exceptions.ConnectionError
        with mock.patch("data_sources.requests.post",
                        side_effect=error) as post:
            document = client.get_cve("CVE-2021-41773")
        self.assertEqual(post.call_count, 2)
        self.assertEqual(document["cvss"], 9.8)
        self.assertEqual(client.mode, "examples")

    def test_rate_limit_429_falls_back_to_examples(self):
        client = self.vulners_client()
        answer = fake_answer(429, {"result": "error",
                                   "data": {"error": "rate limited"}})
        with mock.patch("data_sources.requests.post", return_value=answer):
            documents = client.search_top_cves(7.0, 30, 5)
        self.assertEqual([item["id"] for item in documents],
                         ["CVE-2026-000001"])
        self.assertEqual(client.mode, "examples")

    def test_live_search_answer_is_parsed_and_sorted(self):
        # структура настоящего ответа поиска: список находок в data.search
        client = self.vulners_client()
        answer = fake_answer(200, {"result": "OK", "data": {
            "total": 2,
            "search": [
                {"_id": "CVE-2026-000001",
                 "_source": {"id": "CVE-2026-000001", "type": "cve",
                             "title": "First", "published":
                                 "2026-12-01T00:00:00",
                             "cvss": {"score": 9.5,
                                      "vector": "AV:N/AC:L"},
                             "href": "https://vulners.com/cve/1"},
                 "flatDescription": "Short description"},
                {"_id": "broken"},
                {"_id": "CVE-2026-000002",
                 "_source": {"id": "CVE-2026-000002", "type": "cve",
                             "title": "Second", "published":
                                 "2026-12-02T00:00:00",
                             "cvss": {"score": 10.0},
                             "description": "Full description",
                             "href": "https://vulners.com/cve/2"}},
            ]}})
        with mock.patch("data_sources.requests.post",
                        return_value=answer) as post:
            documents = client.search_top_cves(7.0, 30, 5)
        self.assertEqual([item["id"] for item in documents],
                         ["CVE-2026-000002", "CVE-2026-000001"])
        self.assertEqual(documents[1]["cvss_vector"], "AV:N/AC:L")
        self.assertEqual(documents[1]["description"], "Short description")
        self.assertEqual(documents[0]["description"], "Full description")
        # диапазон CVSS — только в виде [от TO до]: запись >= ломает запрос
        query = post.call_args.kwargs["json"]["query"]
        self.assertIn("cvss.score:[7.0 TO 10.0]", query)
        self.assertNotIn(">=", query)
        self.assertIn("type:cve AND published:[", query)

    def test_search_answer_with_documents_field_is_supported(self):
        client = self.vulners_client()
        answer = fake_answer(200, {"result": "OK", "data": {
            "documents": {"CVE-2026-000002": {
                "id": "CVE-2026-000002", "type": "cve", "title": "Second",
                "published": "2026-12-02T00:00:00",
                "cvss": {"score": 10.0}}}}})
        with mock.patch("data_sources.requests.post", return_value=answer):
            documents = client.search_top_cves(7.0, 30, 5)
        self.assertEqual([item["id"] for item in documents],
                         ["CVE-2026-000002"])

    def test_search_applies_cvss_threshold(self):
        client = self.vulners_client(api_key="")
        self.assertEqual(len(client.search_top_cves(7.0, 30, 5)), 1)
        self.assertEqual(client.search_top_cves(9.9, 30, 5), [])

    def test_normalize_cve_supports_old_format(self):
        old = {"_id": "CVE-2020-1234", "cvss3": {"score": "9.1"}}
        self.assertEqual(normalize_cve(old)["cvss"], 9.1)
        broken = {"id": []}
        self.assertIsNone(normalize_cve(broken)["cvss"])

    def test_unexpected_documents_do_not_crash(self):
        client = self.vulners_client()
        answer = fake_answer(200, {"result": "OK", "data": {"documents": [
            "испорченный документ",
            {"id": ["CVE-2026-000002"], "cvss": "9.1"},
            {"id": "CVE-2026-000003", "cvss": {"score": "высокий"}},
        ]}})
        with mock.patch("data_sources.requests.post", return_value=answer):
            documents = client.search_top_cves(7.0, 30, 5)
        self.assertEqual(documents, [])
        self.assertEqual(client.mode, "api")

    def test_offline_reason_names_the_real_error(self):
        client = self.vulners_client()
        answer = fake_answer(401, {"result": "error",
                                   "data": {"error": "Unknown api key"}})
        with mock.patch("data_sources.requests.post", return_value=answer):
            document = client.get_cve("CVE-2021-41773")
        self.assertEqual(document["cvss"], 9.8)
        self.assertIn("401", client.stats()["reason"])

    def test_cve_is_found_in_list_of_documents(self):
        client = self.vulners_client()
        documents = list(VULNERS_ANSWER["data"]["documents"].values())
        answer = fake_answer(200, {"result": "OK",
                                   "data": {"documents": documents}})
        with mock.patch("data_sources.requests.post", return_value=answer):
            document = client.get_cve("CVE-2021-41773")
        self.assertEqual(document["cvss"], 9.8)

    def test_normalize_cve_rejects_broken_documents(self):
        for broken in (None, "CVE-2021-41773", {}, []):
            self.assertIsNone(normalize_cve(broken))
        document = normalize_cve({"id": "CVE-2021-41773", "cvss": "9.8"})
        self.assertEqual(document["id"], "CVE-2021-41773")
        self.assertIsNone(document["cvss"])

    def test_collected_holds_documents_used_in_analysis(self):
        client = self.vulners_client(api_key="")
        client.get_cve("CVE-2021-41773")
        client.search_top_cves(7.0, 30, 5)
        collected = client.collected()
        self.assertEqual(list(collected),
                         ["CVE-2021-41773", "CVE-2026-000001"])
        self.assertEqual(collected["CVE-2021-41773"]["cvss"], 9.8)
        self.assertEqual(set(collected["CVE-2026-000001"]),
                         {"cvss", "cvss_vector", "published", "title", "url"})
        self.assertEqual(client.stats()["search_found"], 1)


if __name__ == "__main__":
    unittest.main()
