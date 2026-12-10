"""Настройки скрипта: чтение файла .env и переменных окружения.

Ключи API и рабочие параметры (пути к логам, пороговые значения) не
хранятся в коде. В репозитории лежит только пример файла настроек —
.env.example; сам файл .env в репозиторий не попадает.

Если файла .env нет, используются значения по умолчанию, поэтому скрипт
запускается и на «чистом» клоне репозитория.
"""
from __future__ import annotations

import dataclasses
import logging
import os
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent
ENV_FILE = BASE_DIR / ".env"


@dataclass
class Settings:
    """Все настройки скрипта; здесь же — значения по умолчанию."""

    # --- Источники данных ---
    log_path: Path = BASE_DIR / "logs" / "eve.json"
    vt_api_key: str = ""
    vulners_api_key: str = ""
    api_timeout: float = 20.0
    vt_request_delay: float = 16.0
    api_retry_delay: float = 10.0
    vulners_request_delay: float = 1.0
    vt_max_ips: int = 10
    vulners_days: int = 30
    vulners_top: int = 5

    # --- Пороговые значения ---
    alert_threshold: int = 10
    dns_threshold: int = 50
    cvss_threshold: float = 7.0
    vt_malicious_max: int = 30

    # --- Формула оценки риска ---
    risk_weight_cvss: float = 0.4
    risk_weight_vt: float = 0.3
    risk_weight_log: float = 0.3
    risk_critical: float = 80.0
    risk_high: float = 60.0
    risk_medium: float = 40.0

    # --- Отчёт ---
    output_dir: Path = BASE_DIR / "output"
    report_format: str = "both"
    chart_top: int = 5

    # --- Уведомления (необязательно) ---
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    email_smtp_server: str = ""
    email_smtp_port: int = 587
    email_from: str = ""
    email_to: str = ""
    email_password: str = ""

    def risk_weights(self) -> dict:
        """Веса факторов в формуле оценки риска."""
        return {
            "cvss": self.risk_weight_cvss,
            "vt": self.risk_weight_vt,
            "log": self.risk_weight_log,
        }

    def public_view(self) -> dict:
        """Настройки для отчёта — без ключей и паролей."""
        hidden = {"vt_api_key", "vulners_api_key", "telegram_bot_token",
                  "email_password"}
        view = {}
        for field in dataclasses.fields(self):
            value = getattr(self, field.name)
            if field.name in hidden:
                view[field.name] = "задан" if value else "не задан"
            elif isinstance(value, Path):
                view[field.name] = display_path(value)
            else:
                view[field.name] = value
        return view


def display_path(path) -> str:
    """Путь для вывода в консоль и отчёт: относительно папки скрипта,
    если файл лежит внутри проекта."""
    try:
        return str(Path(path).relative_to(BASE_DIR))
    except ValueError:
        return str(path)


def read_env_file(path: Path) -> dict:
    """Читает файл .env со строками вида KEY=VALUE.

    Комментарии начинаются с #, кавычки вокруг значения отбрасываются.
    Отдельная библиотека (python-dotenv) не нужна — формат простой.
    """
    values = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip("\"'")
    return values


def _apply(settings: Settings, field_name: str, raw: str) -> None:
    """Записывает одно значение в настройку, приводя к нужному типу."""
    current = getattr(settings, field_name)
    try:
        if isinstance(current, Path):
            value = resolve_path(raw)
        elif isinstance(current, str):
            value = raw
        else:
            value = type(current)(raw)
    except ValueError:
        logger.warning(
            "Настройка %s: значение «%s» не распознано, "
            "используется значение по умолчанию — %s",
            field_name.upper(), raw, current)
        return
    setattr(settings, field_name, value)


def resolve_path(value) -> Path:
    """Возвращает абсолютный путь: относительные пути отсчитываются
    от папки скрипта, поэтому запуск из любого каталога работает."""
    path = Path(value)
    if not path.is_absolute():
        path = BASE_DIR / path
    return path


def load_settings(env_file: Path = ENV_FILE) -> Settings:
    """Собирает настройки: значения по умолчанию → .env → окружение.

    Имя переменной в .env — это имя поля Settings в верхнем регистре
    (например, LOG_PATH, CVSS_THRESHOLD, VT_API_KEY).
    """
    settings = Settings()
    env_values = read_env_file(env_file)
    for field in dataclasses.fields(Settings):
        name = field.name.upper()
        raw = os.environ.get(name) or env_values.get(name)
        if raw:
            _apply(settings, field.name, raw.strip())
    return settings


def apply_cli_options(settings: Settings, options: dict) -> Settings:
    """Применяет параметры командной строки поверх настроек из .env.

    В options передаются только те параметры, которые пользователь
    действительно указал (значение None игнорируется).
    """
    for field_name, value in options.items():
        if value is None:
            continue
        if isinstance(getattr(settings, field_name), Path):
            value = resolve_path(value)
        setattr(settings, field_name, value)
    return settings
