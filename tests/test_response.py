"""Тесты этапа 3: реагирование на угрозы и уведомления."""
import json
import smtplib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import requests

import response
from settings import Settings


def make_threat(threat_type, level, indicator):
    """Угроза минимального вида — как в отчёте."""
    prefix = "ip" if threat_type == "ip_address" else "cve"
    return {
        "id": f"{prefix}:{indicator}",
        "type": threat_type,
        "indicator": indicator,
        "title": "Тестовая угроза",
        "reasons": ["событий в логах: 10"],
        "risk": {"level": level, "score": 50.0},
    }


class RespondTest(unittest.TestCase):
    """Реагирование зависит от уровня риска."""

    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.output_dir = Path(temp_dir.name)
        self.settings = Settings(output_dir=self.output_dir)

    def read_blocked(self):
        path = self.output_dir / "blocked_ips.json"
        return json.loads(path.read_text(encoding="utf-8"))

    def test_critical_ip_is_blocked_and_notified(self):
        threat = make_threat("ip_address", "критический", "203.0.113.77")
        with mock.patch.object(response, "notify_threats") as notify:
            actions = response.respond_to_threats([threat], self.settings)
        self.assertEqual(actions["ip:203.0.113.77"],
                         ["имитация блокировки IP", "уведомление"])
        notify.assert_called_once()
        blocked = self.read_blocked()
        self.assertEqual([item["ip"] for item in blocked],
                         ["203.0.113.77"])
        self.assertEqual(blocked[0]["mode"], "имитация")

    def test_high_level_only_notifies(self):
        threat = make_threat("ip_address", "высокий", "198.51.100.23")
        with mock.patch.object(response, "notify_threats") as notify:
            actions = response.respond_to_threats([threat], self.settings)
        self.assertEqual(actions["ip:198.51.100.23"], ["уведомление"])
        notify.assert_called_once()
        self.assertEqual(self.read_blocked(), [])

    def test_medium_and_low_levels_are_only_logged(self):
        threats = [make_threat("ip_address", "средний", "198.51.100.1"),
                   make_threat("ip_address", "низкий", "198.51.100.2")]
        with mock.patch.object(response, "notify_threats") as notify:
            actions = response.respond_to_threats(threats, self.settings)
        self.assertEqual(actions["ip:198.51.100.1"], ["запись в журнал"])
        self.assertEqual(actions["ip:198.51.100.2"], ["запись в журнал"])
        # уведомлять некого — функция получила пустой список
        notify.assert_called_once_with([], self.settings)

    def test_critical_vulnerability_gets_recommendation(self):
        threat = make_threat("vulnerability", "критический", "CVE-2021-41773")
        with mock.patch.object(response, "notify_threats"):
            actions = response.respond_to_threats([threat], self.settings)
        self.assertEqual(
            actions["cve:CVE-2021-41773"],
            ["рекомендация: установить обновление", "уведомление"])
        self.assertEqual(self.read_blocked(), [])


class NotificationTest(unittest.TestCase):
    """Отправка уведомлений (на моках, без выхода в сеть)."""

    def test_telegram_message_is_sent(self):
        answer = mock.Mock(status_code=200)
        with mock.patch("response.requests.post", return_value=answer) as post:
            sent = response.send_telegram("текст", "token", "12345", 5)
        self.assertTrue(sent)
        self.assertEqual(post.call_args.kwargs["data"],
                         {"chat_id": "12345", "text": "текст"})

    def test_telegram_network_error_does_not_raise(self):
        with mock.patch("response.requests.post",
                        side_effect=requests.exceptions.ConnectionError):
            self.assertFalse(
                response.send_telegram("текст", "token", "12345", 5))

    def test_telegram_error_status_is_reported(self):
        answer = mock.Mock(status_code=400)
        with mock.patch("response.requests.post", return_value=answer):
            self.assertFalse(
                response.send_telegram("текст", "token", "12345", 5))

    def test_email_is_sent(self):
        settings = Settings(email_smtp_server="smtp.example.com",
                            email_from="bot@example.com",
                            email_to="admin@example.com")
        with mock.patch("response.smtplib.SMTP") as smtp:
            sent = response.send_email("Тема", "текст", settings)
        self.assertTrue(sent)
        smtp.assert_called_once_with("smtp.example.com", 587, timeout=20.0)
        smtp.return_value.__enter__.return_value.send_message \
            .assert_called_once()

    def test_email_error_does_not_raise(self):
        settings = Settings(email_smtp_server="smtp.example.com",
                            email_from="bot@example.com",
                            email_to="admin@example.com")
        with mock.patch("response.smtplib.SMTP",
                        side_effect=smtplib.SMTPConnectError(421, "test")):
            self.assertFalse(response.send_email("Тема", "текст", settings))

    def test_email_with_password_uses_starttls(self):
        settings = Settings(email_smtp_server="smtp.example.com",
                            email_from="bot@example.com",
                            email_to="admin@example.com",
                            email_password="app-password")
        with mock.patch("response.smtplib.SMTP") as smtp:
            sent = response.send_email("Тема", "текст", settings)
        self.assertTrue(sent)
        server = smtp.return_value.__enter__.return_value
        server.starttls.assert_called_once()
        server.login.assert_called_once_with("bot@example.com", "app-password")

    def test_email_on_port_465_uses_ssl(self):
        # как у Яндекса: порт 465 — шифрование сразу, STARTTLS не нужен
        settings = Settings(email_smtp_server="smtp.example.com",
                            email_smtp_port=465, email_from="bot@example.com",
                            email_to="admin@example.com",
                            email_password="app-password")
        with mock.patch("response.smtplib.SMTP_SSL") as smtp:
            sent = response.send_email("Тема", "текст", settings)
        self.assertTrue(sent)
        smtp.assert_called_once_with("smtp.example.com", 465, timeout=20.0)
        server = smtp.return_value.__enter__.return_value
        server.starttls.assert_not_called()
        server.login.assert_called_once_with("bot@example.com", "app-password")
        server.send_message.assert_called_once()


if __name__ == "__main__":
    unittest.main()
