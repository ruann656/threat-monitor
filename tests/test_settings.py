"""Тесты чтения настроек: файл .env, переменные окружения, ключи CLI."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import settings
from settings import Settings


class SettingsTest(unittest.TestCase):
    """Настройки берутся из .env, а не из кода."""

    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.env_file = Path(temp_dir.name) / ".env"

    def write_env(self, text):
        self.env_file.write_text(text, encoding="utf-8")

    def test_env_file_is_parsed(self):
        self.write_env("# комментарий\nCVSS_THRESHOLD=9.0\n\n"
                       "VT_API_KEY=\"abc\"\nСТРОКА_БЕЗ_ЗНАКА_РАВНО\n")
        values = settings.read_env_file(self.env_file)
        self.assertEqual(values, {"CVSS_THRESHOLD": "9.0",
                                  "VT_API_KEY": "abc"})

    def test_missing_env_file_gives_no_values(self):
        self.assertEqual(settings.read_env_file(self.env_file), {})

    def test_defaults_are_used_without_env_file(self):
        with mock.patch("settings.os.environ", {}):
            loaded = settings.load_settings(self.env_file)
        self.assertEqual(loaded.cvss_threshold, 7.0)
        self.assertEqual(loaded.alert_threshold, 10)
        self.assertEqual(loaded.vt_api_key, "")

    def test_values_from_env_override_defaults(self):
        self.write_env("CVSS_THRESHOLD=9.0\nVT_API_KEY=abc\n"
                       "ALERT_THRESHOLD=20\n")
        with mock.patch("settings.os.environ", {}):
            loaded = settings.load_settings(self.env_file)
        self.assertEqual(loaded.cvss_threshold, 9.0)
        self.assertEqual(loaded.vt_api_key, "abc")
        self.assertEqual(loaded.alert_threshold, 20)
        self.assertEqual(loaded.dns_threshold, 50)  # не указано — по умолчанию

    def test_invalid_value_keeps_default(self):
        self.write_env("ALERT_THRESHOLD=много\nCVSS_THRESHOLD=abc\n")
        with mock.patch("settings.os.environ", {}):
            loaded = settings.load_settings(self.env_file)
        self.assertEqual(loaded.alert_threshold, 10)
        self.assertEqual(loaded.cvss_threshold, 7.0)

    def test_environment_variable_wins_over_env_file(self):
        self.write_env("CVSS_THRESHOLD=8.0\n")
        environment = {"CVSS_THRESHOLD": "9.5"}
        with mock.patch("settings.os.environ", environment):
            loaded = settings.load_settings(self.env_file)
        self.assertEqual(loaded.cvss_threshold, 9.5)

    def test_relative_paths_start_from_project_folder(self):
        self.write_env("LOG_PATH=logs/other.json\n")
        with mock.patch("settings.os.environ", {}):
            loaded = settings.load_settings(self.env_file)
        self.assertEqual(loaded.log_path,
                         settings.BASE_DIR / "logs" / "other.json")

    def test_cli_options_win_and_none_is_ignored(self):
        loaded = Settings()
        options = {"cvss_threshold": 9.5, "report_format": None}
        settings.apply_cli_options(loaded, options)
        self.assertEqual(loaded.cvss_threshold, 9.5)
        self.assertEqual(loaded.report_format, "both")  # None не применяется

    def test_secrets_are_not_shown_in_report_view(self):
        loaded = Settings(vt_api_key="secret-vt", vulners_api_key="secret-vn",
                          email_password="secret-pass")
        view = str(loaded.public_view())
        self.assertNotIn("secret", view)
        self.assertEqual(loaded.public_view()["vt_api_key"], "задан")

    def test_addresses_are_not_shown_in_report_view(self):
        loaded = Settings(telegram_chat_id="123456789",
                          email_from="bot@example.com",
                          email_to="admin@example.com")
        view = json.dumps(loaded.public_view())
        self.assertNotIn("@example.com", view)
        self.assertNotIn("123456789", view)
        self.assertEqual(loaded.public_view()["email_to"], "задан")

    def test_env_in_windows_encoding_is_read(self):
        # .env с русским комментарием, сохранённый в Windows-1251
        self.env_file.write_bytes(
            "# комментарий\nALERT_THRESHOLD=20\n".encode("cp1251"))
        self.assertEqual(settings.read_env_file(self.env_file),
                         {"ALERT_THRESHOLD": "20"})

    def test_env_saved_by_powershell_is_read(self):
        self.env_file.write_text("VT_API_KEY=abc\n", encoding="utf-16")
        with mock.patch("settings.os.environ", {}):
            loaded = settings.load_settings(self.env_file)
        self.assertEqual(loaded.vt_api_key, "abc")

    def test_validate_fixes_meaningless_values(self):
        loaded = Settings(alert_threshold=0, dns_threshold=-5,
                          cvss_threshold=15, vt_request_delay=-1,
                          chart_top=0, report_format="xml", risk_high=95)
        messages = loaded.validate()
        self.assertEqual(loaded.alert_threshold, 10)
        self.assertEqual(loaded.dns_threshold, 50)
        self.assertEqual(loaded.cvss_threshold, 7.0)
        self.assertEqual(loaded.vt_request_delay, 16.0)
        self.assertEqual(loaded.chart_top, 5)
        self.assertEqual(loaded.report_format, "both")
        self.assertEqual((loaded.risk_medium, loaded.risk_high,
                          loaded.risk_critical), (40.0, 60.0, 80.0))
        # порог, порог DNS, CVSS, пауза, топ, формат и три границы уровней
        self.assertEqual(len(messages), 9)
        self.assertTrue(all("некорректное" in message
                            for message in messages))

    def test_nan_from_env_is_reset(self):
        self.write_env("CVSS_THRESHOLD=nan\n")
        with mock.patch("settings.os.environ", {}):
            loaded = settings.load_settings(self.env_file)
        self.assertNotEqual(loaded.cvss_threshold, loaded.cvss_threshold)
        self.assertTrue(loaded.validate())
        self.assertEqual(loaded.cvss_threshold, 7.0)

    def test_valid_settings_give_no_warnings(self):
        self.assertEqual(
            Settings(cvss_threshold=0, alert_threshold=1).validate(), [])


if __name__ == "__main__":
    unittest.main()
