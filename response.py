"""Этап 3. Реагирование на угрозы.

Реальная блокировка не выполняется — она имитируется: IP-адрес
заносится в файл blocked_ips.json, а в консоль выводится сообщение.
Уведомления приходят в консоль и, если настроены, в Telegram или на e-mail.

Действия зависят от уровня риска:
  * критический — имитация блокировки IP-адреса и уведомление;
  * высокий — только уведомление;
  * средний и низкий — запись в журнал.
"""
from __future__ import annotations

import json
import logging
import smtplib
import socket
from datetime import datetime
from email.message import EmailMessage
from pathlib import Path

import requests

from analysis import (LEVEL_CRITICAL, LEVEL_HIGH, LEVEL_LOW, LEVEL_MEDIUM)

logger = logging.getLogger(__name__)

# Какие действия выполняются для каждого уровня риска.
ACTIONS_BY_LEVEL = {
    LEVEL_CRITICAL: ("block", "notify"),
    LEVEL_HIGH: ("notify",),
    LEVEL_MEDIUM: ("log",),
    LEVEL_LOW: ("log",),
}


def simulate_block_ip(threat: dict, blocked_at: str) -> dict:
    """Имитирует блокировку IP-адреса.

    Реально ничего не блокируется — готовится запись для файла
    blocked_ips.json, как если бы адрес внесли в список блокировки
    межсетевого экрана.
    """
    return {
        "ip": threat["indicator"],
        "risk_score": threat["risk"]["score"],
        "risk_level": threat["risk"]["level"],
        "reason": "; ".join(threat["reasons"]),
        "blocked_at": blocked_at,
        "mode": "имитация",
    }


def save_blocked_ips(blocked: list, output_dir: Path) -> None:
    """Сохраняет список «заблокированных» адресов в blocked_ips.json."""
    try:
        with open(Path(output_dir) / "blocked_ips.json", "w",
                  encoding="utf-8") as file:
            json.dump(blocked, file, ensure_ascii=False, indent=2)
    except OSError as error:
        logger.error("Не удалось сохранить список блокировок: %s", error)


def format_threat(threat: dict) -> str:
    """Краткое описание угрозы для сообщений и уведомлений."""
    return (f"[{threat['risk']['level'].upper()}] {threat['indicator']} — "
            f"{threat['title']} (риск {threat['risk']['score']})")


def format_notification(threats: list) -> str:
    """Текст сводного уведомления (с запасом укладывается в лимит
    Telegram — 4096 символов)."""
    lines = ["Найдены угрозы информационной безопасности:"]
    lines += [format_threat(threat) for threat in threats[:10]]
    if len(threats) > 10:
        lines.append(f"... и ещё {len(threats) - 10}")
    return "\n".join(lines)[:4000]


def send_telegram(text: str, bot_token: str, chat_id: str,
                  timeout: float) -> bool:
    """Отправляет сообщение в Telegram через Bot API.

    Returns:
        True, если сообщение отправлено, иначе False.
    """
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    try:
        answer = requests.post(url, data={"chat_id": chat_id, "text": text},
                               timeout=timeout)
    except requests.exceptions.RequestException as error:
        logger.warning("Telegram: уведомление не отправлено (%s)",
                       type(error).__name__)
        return False
    if answer.status_code != 200:
        logger.warning("Telegram: уведомление не отправлено (HTTP %d)",
                       answer.status_code)
        return False
    logger.info("Telegram: уведомление отправлено")
    return True


def send_email(subject: str, text: str, settings) -> bool:
    """Отправляет письмо через SMTP.

    Returns:
        True, если письмо отправлено, иначе False.
    """
    message = EmailMessage()
    message["From"] = settings.email_from
    message["To"] = settings.email_to
    message["Subject"] = subject
    message.set_content(text)
    try:
        # Порт 465 — SMTPS: канал шифруется сразу (SMTP_SSL). На остальных
        # портах (обычно 587) подключение начинается без шифрования, а
        # STARTTLS включается после рукопожатия.
        connection = (smtplib.SMTP_SSL if settings.email_smtp_port == 465
                      else smtplib.SMTP)
        with connection(settings.email_smtp_server,
                        settings.email_smtp_port,
                        timeout=settings.api_timeout) as server:
            if settings.email_password:
                if connection is smtplib.SMTP:
                    server.starttls()
                server.login(settings.email_from, settings.email_password)
            server.send_message(message)
    except (smtplib.SMTPException, OSError) as error:
        # socket.timeout в Python 3.8–3.9 не входит в TimeoutError.
        if isinstance(error, (TimeoutError, socket.timeout)):
            logger.warning(
                "E-mail: уведомление не отправлено — %s:%s не отвечает "
                "за %.0f с. Почтовые порты может блокировать VPN или сеть",
                settings.email_smtp_server, settings.email_smtp_port,
                settings.api_timeout)
        else:
            logger.warning("E-mail: уведомление не отправлено (%s)",
                           type(error).__name__)
        return False
    # Адрес получателя в журнал не пишется: файл журнала могут показать
    # другим или опубликовать вместе с отчётом.
    logger.info("E-mail: уведомление отправлено")
    return True


def notify_threats(threats: list, settings) -> int:
    """Уведомляет об угрозах: в консоль и, если настроено, в Telegram
    и на e-mail.

    Returns:
        Число отправленных внешних уведомлений (0 — только консоль).
    """
    if not threats:
        logger.info("Угроз критического и высокого уровня нет — "
                    "уведомления не требуются")
        return 0
    logger.info("Уведомления об угрозах (%d) выведены в консоль выше",
                len(threats))
    text = format_notification(threats)
    sent = 0
    if settings.telegram_bot_token and settings.telegram_chat_id:
        sent += send_telegram(text, settings.telegram_bot_token,
                              settings.telegram_chat_id, settings.api_timeout)
    else:
        logger.info("Telegram не настроен — уведомление выведено в консоль")
    if settings.email_smtp_server and settings.email_to:
        sent += send_email("Найдены угрозы информационной безопасности",
                           text, settings)
    else:
        logger.info("E-mail не настроен — уведомление выведено в консоль")
    return sent


def respond_to_threats(threats: list, settings) -> dict:
    """Реагирует на каждую угрозу в зависимости от уровня риска.

    Args:
        threats: список угроз из analysis.analyze;
        settings: настройки скрипта.

    Returns:
        Словарь «идентификатор угрозы → список выполненных действий».
    """
    actions_by_threat = {}
    blocked = []
    to_notify = []
    blocked_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for threat in threats:
        level = threat["risk"]["level"]
        actions = []
        for action in ACTIONS_BY_LEVEL[level]:
            if action == "block" and threat["type"] == "ip_address":
                blocked.append(simulate_block_ip(threat, blocked_at))
                actions.append("имитация блокировки IP")
            elif action == "block":
                # Уязвимость заблокировать нельзя — только рекомендация.
                actions.append("рекомендация: установить обновление")
            elif action == "notify":
                actions.append("уведомление")
                to_notify.append(threat)
            else:
                actions.append("запись в журнал")
        message = f"{format_threat(threat)} — {', '.join(actions)}"
        if level in (LEVEL_CRITICAL, LEVEL_HIGH):
            logger.warning("РЕАГИРОВАНИЕ: %s", message)
        else:
            logger.info("РЕАГИРОВАНИЕ: %s", message)
        actions_by_threat[threat["id"]] = actions
    save_blocked_ips(blocked, settings.output_dir)
    notify_threats(to_notify, settings)
    return actions_by_threat
