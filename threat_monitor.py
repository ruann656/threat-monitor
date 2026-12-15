"""Автоматизированный мониторинг и реагирование на угрозы.

Скрипт проходит четыре этапа:
  1. Сбор данных — логи Suricata, API VirusTotal, API Vulners.
  2. Анализ — поиск подозрительных IP и опасных уязвимостей, оценка
     риска по каждой угрозе.
  3. Реагирование — имитация блокировки, уведомления, запись в журнал.
  4. Отчёт — файл JSON/CSV и графики PNG в папке output/.

Примеры запуска:
    python threat_monitor.py
    python threat_monitor.py --cvss-threshold 9.0 --format json
    python threat_monitor.py --no-api     # не обращаться к API
    python threat_monitor.py --no-notify  # уведомления только в консоль

Ключи API и настройки читаются из файла .env (см. .env.example).
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

import analysis
import data_sources
import reporting
import response
from settings import (apply_cli_options, display_path, load_settings)

logger = logging.getLogger(__name__)

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_NO_DATA = 2


def parse_args(argv=None):
    """Параметры командной строки. Каждый из них перекрывает значение
    из файла .env."""
    parser = argparse.ArgumentParser(
        prog="threat_monitor.py",
        description="Поиск угроз в логах Suricata и данных VirusTotal и "
                    "Vulners, реагирование, отчёт и графики.")
    parser.add_argument("--logs", type=Path, metavar="PATH",
                        help="путь к логу Suricata (по умолчанию LOG_PATH "
                             "из .env)")
    parser.add_argument("--cvss-threshold", type=float, metavar="FLOAT",
                        help="минимальный CVSS-балл уязвимости "
                             "(по умолчанию CVSS_THRESHOLD из .env)")
    parser.add_argument("--format", dest="report_format",
                        choices=("json", "csv", "both"),
                        help="формат отчёта (по умолчанию REPORT_FORMAT "
                             "из .env)")
    parser.add_argument("--output", type=Path, metavar="DIR",
                        help="каталог для отчёта, графиков и журнала "
                             "(по умолчанию OUTPUT_DIR из .env)")
    parser.add_argument("--top", type=int, metavar="N",
                        help="сколько IP-адресов показать на графике "
                             "(по умолчанию CHART_TOP из .env)")
    parser.add_argument("--no-api", action="store_true",
                        help="не обращаться к API — использовать "
                             "сохранённые примеры ответов")
    parser.add_argument("--no-notify", action="store_true",
                        help="не отправлять уведомления в Telegram и на "
                             "e-mail — только вывод в консоль")
    parser.add_argument("--verbose", action="store_true",
                        help="подробный журнал (уровень DEBUG)")
    return parser.parse_args(argv)


def make_console_tolerant() -> None:
    """Разрешает консоли заменять символы, которые не отображаются в её
    кодировке, вместо аварийного завершения (актуально для Windows)."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except (ValueError, OSError):
                pass


def setup_logging(output_dir: Path, verbose: bool = False) -> None:
    """Настраивает журнал: сообщения пишутся в консоль и в файл
    output/threat_monitor.log (журнал текущего запуска)."""
    root = logging.getLogger()
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    # Сторонние библиотеки (matplotlib подбирает шрифты и в режиме
    # --verbose заваливает консоль отладочными сообщениями) — для них
    # остаются только предупреждения.
    for name in ("matplotlib", "PIL", "urllib3"):
        logging.getLogger(name).setLevel(logging.WARNING)
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)-7s %(message)s", "%H:%M:%S"))
    root.addHandler(console)
    try:
        file_handler = logging.FileHandler(
            Path(output_dir) / "threat_monitor.log", mode="w",
            encoding="utf-8")
        file_handler.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)-7s [%(module)s] %(message)s",
            "%Y-%m-%d %H:%M:%S"))
        root.addHandler(file_handler)
    except OSError as error:
        root.warning("Журнал не будет записан в файл: %s", error)


def close_logging() -> None:
    """Закрывает обработчики журнала — файл журнала освобождается."""
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
        handler.close()


def print_summary(report: dict, report_files: list,
                  chart_files: list) -> None:
    """Выводит итоги анализа в консоль."""
    summary = report["summary"]
    levels = ", ".join(f"{level}: {count}"
                       for level, count in summary["by_level"].items())
    report_paths = ", ".join(display_path(path) for path in report_files)
    chart_paths = ", ".join(display_path(path) for path in chart_files)
    print()
    print("=" * 64)
    print("ИТОГИ АНАЛИЗА")
    print("=" * 64)
    print(f"Найдено угроз: {summary['threats_total']} ({levels})")
    for threat in report["threats"]:
        level = threat["risk"]["level"].upper()
        print(f"  [{level}]".ljust(16)
              + f"{threat['indicator']:<16}"
              + f"риск {threat['risk']['score']:>5} — {threat['title']}")
    if summary["blocked_ips"]:
        print("Заблокировано (имитация): "
              + ", ".join(summary["blocked_ips"]))
    print("Отчёт: " + (report_paths or "не создан"))
    print("Графики: " + (chart_paths or "не созданы"))


def run(settings, use_api: bool) -> int:
    """Выполняет этапы 1–4 и возвращает код завершения."""
    # Этап 1. Сбор данных: логи Suricata и подключение к API.
    events, log_stats = data_sources.load_suricata_events(
        settings.log_path)
    vt_client = data_sources.VirusTotalClient(
        api_key=settings.vt_api_key, timeout=settings.api_timeout,
        pause=settings.vt_request_delay,
        retry_delay=settings.api_retry_delay, use_api=use_api)
    vulners_client = data_sources.VulnersClient(
        api_key=settings.vulners_api_key, timeout=settings.api_timeout,
        pause=settings.vulners_request_delay,
        retry_delay=settings.api_retry_delay, use_api=use_api)
    for client in (vt_client, vulners_client):
        if client.mode == "api":
            logger.info("%s: выполняются запросы к API", client.service)
        else:
            logger.warning("%s: %s — используются сохранённые примеры "
                           "ответов", client.service, client.offline_reason)

    # Этап 2. Анализ: подозрительные IP, опасные уязвимости, риск.
    threats, ip_stats = analysis.analyze(events, vt_client,
                                         vulners_client, settings)

    # Этап 3. Реагирование в зависимости от уровня риска.
    actions = response.respond_to_threats(threats, settings)
    for threat in threats:
        threat["response"] = actions.get(threat["id"], [])

    # Этап 4. Отчёт и графики.
    report = reporting.build_report(threats, ip_stats, log_stats,
                                    vt_client, vulners_client, settings,
                                    actions, events=events)
    report_files = reporting.save_report(report, actions,
                                         settings.output_dir,
                                         settings.report_format)
    chart_files = reporting.build_charts(report, settings.output_dir,
                                         settings)
    print_summary(report, report_files, chart_files)

    if not events and not threats:
        logger.error("Данные не получены ни от одного источника — "
                     "проверьте путь к логу и доступность API")
        return EXIT_NO_DATA
    return EXIT_OK


def main(argv=None) -> int:
    """Точка входа. Возвращает код завершения:
    0 — успех, 1 — ошибка запуска, 2 — нет данных ни от одного источника.
    """
    args = parse_args(argv)
    settings = apply_cli_options(load_settings(), {
        "log_path": args.logs,
        "cvss_threshold": args.cvss_threshold,
        "report_format": args.report_format,
        "output_dir": args.output,
        "chart_top": args.top,
    })
    if args.no_notify:
        # Внешние уведомления отключены — остаются сообщения в консоли.
        for field_name in ("telegram_bot_token", "telegram_chat_id",
                           "email_smtp_server", "email_from", "email_to",
                           "email_password"):
            setattr(settings, field_name, "")
    make_console_tolerant()
    try:
        settings.output_dir.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        print(f"ОШИБКА: не удалось создать каталог "
              f"{settings.output_dir}: {error}", file=sys.stderr)
        return EXIT_ERROR
    setup_logging(settings.output_dir, args.verbose)
    logger.info("=== Запуск мониторинга угроз ===")
    for message in settings.validate():
        logger.warning("Настройки: %s", message)
    logger.debug("Настройки: %s", settings.public_view())
    try:
        return run(settings, use_api=not args.no_api)
    finally:
        close_logging()


if __name__ == "__main__":
    sys.exit(main())
